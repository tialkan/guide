//! Conflict-free atomic publish of a verified temp file into the user-chosen directory.

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::error::{ClientError, Result};
use crate::fsutil::{create_private, fsync_dir};

/// Validate the destination directory: must exist, be a real directory (not a symlink).
pub fn check_dest_dir(dir: &Path) -> Result<PathBuf> {
    let md = std::fs::symlink_metadata(dir).map_err(|_| ClientError::Other("hedef dizin bulunamadı".into()))?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(ClientError::Other(
            "hedef bir dizin olmalı (bağlantı kabul edilmez)".into(),
        ));
    }
    Ok(dir.canonicalize()?)
}

/// `name`, then `stem (1).ext`, `stem (2).ext`, ...
pub fn candidate_name(name: &str, k: u32) -> String {
    if k == 0 {
        return name.to_owned();
    }
    // Keep a leading-dot name whole; split on the last dot otherwise.
    match name.rfind('.') {
        Some(i) if i > 0 => format!("{} ({k}){}", &name[..i], &name[i..]),
        _ => format!("{name} ({k})"),
    }
}

/// Private temp file in the destination directory (same file system for the final link).
pub fn create_temp_in(dir: &Path, tag: &str) -> Result<(PathBuf, File)> {
    let p = dir.join(format!(".guide-{tag}.part"));
    let _ = std::fs::remove_file(&p);
    let f = create_private(&p)?;
    Ok((p, f))
}

/// Atomically publish `tmp` (already fsynced) as a new file in `dir` without ever
/// overwriting. Uses `link(2)`, which fails with EEXIST and never follows a symlink at
/// the target; `tmp` stays and the caller removes it after journaling the result.
/// Where `link(2)` is refused (Android SELinux: `avc: denied { link }`), falls back to
/// `renameat2(RENAME_NOREPLACE)`, equally atomic and no-clobber; `tmp` is then gone and
/// recovery relies on the identity the caller journaled ([`identity`]).
pub fn publish_no_clobber(tmp: &Path, dir: &Path, file_name: &str) -> Result<PathBuf> {
    let safe = guide_crypto::safe_file_name(file_name)?;
    for k in 0..10_000u32 {
        let name = candidate_name(&safe, k);
        if name.len() > guide_crypto::MAX_FILE_NAME_BYTES {
            return Err(ClientError::Crypto(guide_crypto::CryptoError::FileName));
        }
        let target = dir.join(&name);
        match std::fs::hard_link(tmp, &target).or_else(|e| link_refused_fallback(e, tmp, &target)) {
            Ok(()) => {
                fsync_dir(dir)?;
                return Ok(target);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(ClientError::Other("uygun dosya adı bulunamadı".into()))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn link_refused_fallback(e: std::io::Error, tmp: &Path, target: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    if e.kind() != std::io::ErrorKind::PermissionDenied {
        return Err(e);
    }
    let from = CString::new(tmp.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
    let to = CString::new(target.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
    // SAFETY: two valid NUL-terminated paths; AT_FDCWD resolves them like rename(2).
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn link_refused_fallback(e: std::io::Error, _tmp: &Path, _target: &Path) -> std::io::Result<()> {
    Err(e)
}

/// (device, inode) of `p`, journaled before publishing so recovery works after a rename.
pub fn identity(p: &Path) -> Option<(u64, u64)> {
    file_identity(p)
}

/// Find an already-published copy of `tmp` among the candidate names: by `tmp`'s identity
/// while it exists, otherwise by the journaled `known` identity plus the expected size (guards
/// against inode reuse). The directory is listed once, so a candidate deleted in between
/// (`ad (1)` gone, ours is `ad (2)`) does not stop the search.
pub fn find_published(
    tmp: &Path,
    known: Option<(u64, u64)>,
    size: Option<u64>,
    dir: &Path,
    file_name: &str,
) -> Option<PathBuf> {
    let (t, need_size) = match file_identity(tmp) {
        Some(t) => (t, None),
        None => (known?, size),
    };
    let names: std::collections::HashSet<std::ffi::OsString> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.file_name()))
        .collect();
    for k in 0..10_000u32 {
        let name = candidate_name(file_name, k);
        if !names.contains(std::ffi::OsStr::new(&name)) {
            continue;
        }
        let p = dir.join(name);
        let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
        if m.file_type().is_symlink() || file_identity(&p) != Some(t) {
            continue;
        }
        if need_size.is_some_and(|n| m.len() != n) {
            continue;
        }
        return Some(p);
    }
    None
}

/// (device/volume, inode/file index): equal for two hard links of the same file.
#[cfg(unix)]
fn file_identity(p: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).ok()?;
    Some((m.dev(), m.ino()))
}

/// NTFS: volume serial number + 64-bit file index (`GetFileInformationByHandle`).
#[cfg(windows)]
fn file_identity(p: &Path) -> Option<(u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    let f = File::open(p).ok()?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: valid open handle and out-pointer.
    if unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) } == 0 {
        return None;
    }
    Some((
        info.dwVolumeSerialNumber as u64,
        ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guide-client-test-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn names() {
        assert_eq!(candidate_name("rapor.pdf", 0), "rapor.pdf");
        assert_eq!(candidate_name("rapor.pdf", 1), "rapor (1).pdf");
        assert_eq!(candidate_name("arşiv.tar.gz", 2), "arşiv.tar (2).gz");
        assert_eq!(candidate_name("README", 3), "README (3)");
        assert_eq!(candidate_name(".env", 1), ".env (1)");
    }

    #[test]
    fn publish_never_overwrites_and_rejects_bad_names() {
        let d = tdir("pub");
        std::fs::write(d.join("a.txt"), b"eski").unwrap();
        std::fs::write(d.join("a (1).txt"), b"eski1").unwrap();
        let (tmp, mut f) = create_temp_in(&d, "x").unwrap();
        f.write_all(b"yeni").unwrap();
        f.sync_all().unwrap();
        let out = publish_no_clobber(&tmp, &d, "a.txt").unwrap();
        assert_eq!(out.file_name().unwrap(), "a (2).txt");
        assert_eq!(std::fs::read(d.join("a.txt")).unwrap(), b"eski");
        assert_eq!(std::fs::read(d.join("a (1).txt")).unwrap(), b"eski1");
        assert_eq!(std::fs::read(&out).unwrap(), b"yeni");
        assert_eq!(find_published(&tmp, None, None, &d, "a.txt").unwrap(), out);
        for bad in ["../x", "a/b", "..", "CON.txt", ""] {
            assert!(publish_no_clobber(&tmp, &d, bad).is_err(), "{bad}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_target_not_followed() {
        let d = tdir("sym");
        let outside = tdir("outside");
        std::os::unix::fs::symlink(outside.join("hedef.txt"), d.join("hedef.txt")).unwrap();
        let (tmp, mut f) = create_temp_in(&d, "y").unwrap();
        f.write_all(b"veri").unwrap();
        let out = publish_no_clobber(&tmp, &d, "hedef.txt").unwrap();
        assert_eq!(out.file_name().unwrap(), "hedef (1).txt");
        assert!(!outside.join("hedef.txt").exists());
        std::os::unix::fs::symlink(&outside, d.join("link")).unwrap();
        assert!(check_dest_dir(&d.join("link")).is_err());
        assert!(check_dest_dir(&d).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn recovery_finds_published_file_after_tmp_is_gone() {
        let d = tdir("ren");
        let (tmp, mut f) = create_temp_in(&d, "z").unwrap();
        f.write_all(b"yeni").unwrap();
        f.sync_all().unwrap();
        let id = identity(&tmp);
        let out = publish_no_clobber(&tmp, &d, "b.txt").unwrap();
        // Simulates the rename fallback: the temp name no longer exists after publishing.
        std::fs::remove_file(&tmp).unwrap();
        assert_eq!(find_published(&tmp, id, Some(4), &d, "b.txt").unwrap(), out);
        assert!(
            find_published(&tmp, id, Some(5), &d, "b.txt").is_none(),
            "size must match"
        );
        assert!(find_published(&tmp, None, Some(4), &d, "b.txt").is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn recovery_is_not_stopped_by_a_deleted_earlier_candidate() {
        let d = tdir("gap");
        std::fs::write(d.join("c.txt"), b"eski").unwrap();
        std::fs::write(d.join("c (1).txt"), b"eski1").unwrap();
        let (tmp, mut f) = create_temp_in(&d, "g").unwrap();
        f.write_all(b"yeni").unwrap();
        f.sync_all().unwrap();
        let out = publish_no_clobber(&tmp, &d, "c.txt").unwrap();
        assert_eq!(out.file_name().unwrap(), "c (2).txt");
        std::fs::remove_file(d.join("c (1).txt")).unwrap();
        assert_eq!(find_published(&tmp, None, None, &d, "c.txt").unwrap(), out);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
