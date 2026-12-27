//! Conflict-free publish of a verified temp file into the user-chosen directory: the name it is
//! saved under, the "came from elsewhere" mark of the operating system, and the step that gives the
//! file its name without ever replacing another one.

use std::fs::File;
use std::io::{ErrorKind, Read, Seek, Write};
use std::path::{Path, PathBuf};

use guide_crypto::MAX_FILE_NAME_BYTES;
use sha2::Digest;

use crate::error::{ClientError, Result};
use crate::fsutil::{create_private, fsync_dir};

/// Validate the destination directory: must exist, be a real directory (not a symlink), and take a
/// small file the way a received one is published, so that a file system that cannot is noticed
/// before the download.
pub fn check_dest_dir(dir: &Path) -> Result<Dest> {
    let md = std::fs::symlink_metadata(dir).map_err(|_| ClientError::Other("hedef dizin bulunamadı".into()))?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(ClientError::Other(
            "hedef bir dizin olmalı (bağlantı kabul edilmez)".into(),
        ));
    }
    let dir = dir.canonicalize()?;
    let copies =
        probe(&dir, &STEPS).map_err(|e| ClientError::Other(format!("bu klasöre dosya kaydedilemiyor: {e}")))?;
    Ok(Dest { dir, copies })
}

#[derive(Debug)]
pub struct Dest {
    pub dir: PathBuf,
    /// Files are published by copying here, so there is a moment with two of them.
    pub copies: bool,
}

/// Whether publishing takes a copy.
fn probe(dir: &Path, steps: &Steps) -> Result<bool> {
    let tag = uuid::Uuid::new_v4();
    let (tmp, mut f) = create_temp_in(dir, &tag.to_string())?;
    let mut copies = false;
    let written = f.write_all(b"GUIDE").and_then(|()| f.sync_all());
    drop(f);
    let r = written.map_err(ClientError::from).and_then(|()| {
        publish_as(&tmp, dir, &format!(".guide-{tag}.deneme"), steps, &mut |_, _| {
            copies = true;
            Ok(())
        })
    });
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(r?.path);
    Ok(copies)
}

/// The name a received file is saved under. The sender's signed name stays as it is; this one shows
/// its real extension and cannot be hidden: invisible and direction characters go, any run of
/// spaces becomes one space, a leading dot becomes `_`, and the result is NFC. Applying it twice
/// changes nothing. Names that `safe_file_name` refuses stay refused.
pub fn saved_name(name: &str) -> Result<String> {
    guide_crypto::safe_file_name(name)?;
    let visible: String = name.chars().filter(|c| !is_invisible(*c)).collect();
    let nfc = icu_normalizer::ComposingNormalizerBorrowed::new_nfc().normalize(&visible);
    let spaced = nfc
        .split(|c: char| c.is_whitespace() || c == '\u{2800}')
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = shorten(&spaced, "");
    out.truncate(out.trim_end_matches(['.', ' ']).len());
    if out.starts_with('.') {
        out.replace_range(..1, "_");
    }
    if out.is_empty() {
        out.push_str("dosya");
    }
    // What was removed may have hidden a reserved name (`CO<U+200B>N`).
    if guide_crypto::safe_file_name(&out).is_err() {
        out = shorten(&format!("_{out}"), "");
    }
    Ok(guide_crypto::safe_file_name(&out)?)
}

/// Characters that take no space on screen or change the direction of the text around them
/// (Unicode `Default_Ignorable_Code_Point`, plus the interlinear marks).
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{AD}' | '\u{34F}' | '\u{61C}' | '\u{115F}'..='\u{1160}' | '\u{17B4}'..='\u{17B5}'
        | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}'
        | '\u{FFF0}'..='\u{FFFB}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}'
        | '\u{E0000}'..='\u{E0FFF}')
}

/// `name` with `mark` before its extension, within the length limit: the part before the extension
/// gives way.
fn shorten(name: &str, mark: &str) -> String {
    // Keep a leading-dot name whole; split on the last dot otherwise.
    let at = name
        .rfind('.')
        .filter(|i| *i > 0 && name.len() - i + mark.len() < MAX_FILE_NAME_BYTES)
        .unwrap_or(name.len());
    let (stem, ext) = name.split_at(at);
    let room = MAX_FILE_NAME_BYTES - ext.len() - mark.len();
    let stem = &stem[..stem.floor_char_boundary(room)];
    format!("{stem}{mark}{ext}")
}

/// `name`, then `stem (1).ext`, `stem (2).ext`, ...
pub fn candidate_name(name: &str, k: u32) -> String {
    if k == 0 {
        return name.to_owned();
    }
    shorten(name, &format!(" ({k})"))
}

/// Private temp file in the destination directory (same file system for the final link).
pub fn create_temp_in(dir: &Path, tag: &str) -> Result<(PathBuf, File)> {
    let p = dir.join(format!(".guide-{tag}.part"));
    let _ = std::fs::remove_file(&p);
    let f = create_private(&p)?;
    Ok((p, f))
}

/// Tell the operating system that the file came from another computer, as browsers and mail
/// programs do: SmartScreen and Office Protected View (Windows) and Gatekeeper (macOS) act on this
/// mark. Nothing to do elsewhere. Fails on file systems without streams or attributes.
pub fn mark_received(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut stream = path.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n")
    }
    #[cfg(target_os = "macos")]
    {
        // flags;time (hex);agent;event id
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let id = uuid::Uuid::new_v4().to_string().to_uppercase();
        let value = format!("0081;{now:08x};GUIDE;{id}");
        let path = c_path(path)?;
        // SAFETY: valid NUL-terminated strings; the value is copied.
        let rc = unsafe {
            libc::setxattr(
                path.as_ptr(),
                c"com.apple.quarantine".as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
                0,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = path;
        Ok(())
    }
}

/// Shown with a saved file that [`mark_received`] could not mark.
pub const UNMARKED: &str =
    "Bu klasörde dosyaya \"başka bilgisayardan geldi\" işareti konamadı. Dosyayı açarken bilgisayarınız sizi uyarmaz.";

#[derive(Debug)]
pub struct Published {
    pub path: PathBuf,
    /// False: the file is saved, but carries no mark ([`UNMARKED`]).
    pub marked: bool,
}

/// Called when a file is about to be written under its final name, with that path and the
/// identity of the still empty file; once more when that changes with the first byte.
pub type BeforeCopy<'a> = &'a mut dyn FnMut(&Path, Option<(u64, u64)>) -> Result<()>;

/// The two atomic ways to give the temp file its name. Both fail with `AlreadyExists` when the
/// name is taken, and neither follows a symlink there.
struct Steps {
    link: fn(&Path, &Path) -> std::io::Result<()>,
    rename: fn(&Path, &Path) -> std::io::Result<()>,
}

const STEPS: Steps = Steps {
    link: |from, to| std::fs::hard_link(from, to),
    rename: rename_no_clobber,
};

/// Publish `tmp` (already fsynced) as a new file in `dir` under its [`saved_name`], without ever
/// overwriting. In this order:
/// 1. `link(2)`; `tmp` stays and the caller removes it after journaling the result.
/// 2. A rename that refuses to replace, where links are not supported (FAT, exFAT) or not allowed
///    (Android SELinux). `tmp` is then gone and recovery relies on the identity the caller
///    journaled ([`identity`]).
/// 3. A copy into a file that did not exist, compared with `tmp` afterwards. This is the only step
///    a crash can cut short under the final name, so `before_copy` runs first; what it journals
///    goes to [`settle_copy`] after a restart.
pub fn publish(tmp: &Path, dir: &Path, file_name: &str, before_copy: BeforeCopy) -> Result<Published> {
    publish_as(tmp, dir, &saved_name(file_name)?, &STEPS, before_copy)
}

/// [`publish`] for callers without a journal.
pub fn publish_no_clobber(tmp: &Path, dir: &Path, file_name: &str) -> Result<PathBuf> {
    publish(tmp, dir, file_name, &mut |_, _| Ok(())).map(|p| p.path)
}

fn publish_as(tmp: &Path, dir: &Path, name: &str, steps: &Steps, before_copy: BeforeCopy) -> Result<Published> {
    let mut marked = mark_received(tmp).is_ok();
    for k in 0..10_000u32 {
        let target = dir.join(candidate_name(name, k));
        let taken = |e: &std::io::Error| e.kind() == ErrorKind::AlreadyExists;
        match (steps.link)(tmp, &target).or_else(|e| {
            if taken(&e) {
                Err(e)
            } else {
                (steps.rename)(tmp, &target)
            }
        }) {
            Ok(()) => {}
            Err(e) if taken(&e) => continue,
            Err(_) => {
                let mut from = File::open(tmp)?;
                let to = match create_private(&target) {
                    Err(e) if taken(&e) => continue,
                    r => r?,
                };
                let mut own = identity_of(&to);
                let copied = before_copy(&target, own).and_then(|()| {
                    copy_verified(&mut from, to, &target, &mut |id| {
                        if id == own {
                            return Ok(());
                        }
                        own = id;
                        before_copy(&target, id)
                    })
                });
                match copied {
                    Ok(m) => marked = m,
                    Err(e) => {
                        if own.is_some() && identity(&target) == own {
                            let _ = std::fs::remove_file(&target);
                        }
                        return Err(e);
                    }
                }
            }
        }
        fsync_dir(dir)?;
        return Ok(Published { path: target, marked });
    }
    Err(ClientError::Other("uygun dosya adı bulunamadı".into()))
}

/// Fill the new, empty file `to` at `target` and read it back. `started` gets its identity as soon
/// as it holds something: FAT and exFAT number a file by its first cluster. Returns whether it
/// could be marked.
fn copy_verified(
    from: &mut File,
    mut to: File,
    target: &Path,
    started: &mut dyn FnMut(Option<(u64, u64)>) -> Result<()>,
) -> Result<bool> {
    let marked = mark_received(target).is_ok();
    std::io::copy(&mut (&*from).take(1), &mut to)?;
    started(identity_of(&to))?;
    from.rewind()?;
    to.rewind()?;
    let want = digest(from, &mut to)?;
    to.sync_all()?;
    drop(to);
    if digest(&mut File::open(target)?, &mut std::io::sink())? != want {
        return Err(ClientError::Other("dosya hedef klasöre eksiksiz yazılamadı".into()));
    }
    Ok(marked)
}

/// SHA-256 of what `from` holds, copied to `to` on the way.
fn digest(from: &mut File, to: &mut dyn Write) -> std::io::Result<Vec<u8>> {
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            return Ok(h.finalize().to_vec());
        }
        h.update(&buf[..n]);
        to.write_all(&buf[..n])?;
    }
}

/// After a restart: the copy of `tmp` that was being written to `path` (what `before_copy` was
/// given). `Some` when it is complete. An incomplete one is removed only when it is the very file
/// this device created there and holds nothing but the beginning of `tmp`. Anything else may be the
/// user's own: it stays, and `tmp` is saved beside it.
pub fn settle_copy(
    path: &Path,
    created: Option<(u64, u64)>,
    tmp: &Path,
    size: u64,
    file_hash: &str,
) -> Option<PathBuf> {
    if crate::recv::verify_file(path, size, file_hash).is_ok() {
        return Some(path.to_owned());
    }
    let same_file = created.is_some() && identity(path) == created;
    if same_file && starts_like(path, tmp).unwrap_or(false) {
        let _ = std::fs::remove_file(path);
    }
    None
}

/// Whether `part` is a regular file holding the first bytes of `whole`.
fn starts_like(part: &Path, whole: &Path) -> std::io::Result<bool> {
    if !std::fs::symlink_metadata(part)?.is_file() {
        return Ok(false);
    }
    let (mut part, mut whole) = (File::open(part)?, File::open(whole)?);
    let (mut a, mut b) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
    loop {
        let n = part.read(&mut a)?;
        if n == 0 {
            return Ok(true);
        }
        if whole.read_exact(&mut b[..n]).is_err() || a[..n] != b[..n] {
            return Ok(false);
        }
    }
}

#[cfg(unix)]
fn c_path(p: &Path) -> std::io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(std::io::Error::other)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn rename_no_clobber(from: &Path, to: &Path) -> std::io::Result<()> {
    let (from, to) = (c_path(from)?, c_path(to)?);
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

#[cfg(target_vendor = "apple")]
fn rename_no_clobber(from: &Path, to: &Path) -> std::io::Result<()> {
    let (from, to) = (c_path(from)?, c_path(to)?);
    // SAFETY: two valid NUL-terminated paths.
    if unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(windows)]
fn rename_no_clobber(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
    let wide = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain(std::iter::once(0)).collect() };
    let (from, to) = (wide(from), wide(to));
    // SAFETY: two valid NUL-terminated wide paths. Without MOVEFILE_REPLACE_EXISTING a taken name
    // is an error.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple", windows)))]
fn rename_no_clobber(_from: &Path, _to: &Path) -> std::io::Result<()> {
    Err(ErrorKind::Unsupported.into())
}

/// (device, inode) of `p`, journaled before publishing so recovery works after a rename.
pub fn identity(p: &Path) -> Option<(u64, u64)> {
    file_identity(p)
}

/// Find an already-published copy of `tmp` among the candidate names (of `file_name` and of its
/// [`saved_name`]; up to v0.1.1 files were saved under the sender's name): by `tmp`'s identity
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
    let saved = saved_name(file_name).ok().filter(|s| s != file_name);
    for name in std::iter::once(file_name)
        .chain(saved.as_deref())
        .flat_map(|n| (0..10_000u32).map(move |k| candidate_name(n, k)))
    {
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

#[cfg(unix)]
fn file_identity(p: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).ok()?;
    Some((m.dev(), m.ino()))
}

#[cfg(windows)]
fn file_identity(p: &Path) -> Option<(u64, u64)> {
    identity_of(&File::open(p).ok()?)
}

/// (device/volume, inode/file index): equal for two hard links of the same file.
#[cfg(unix)]
pub(crate) fn identity_of(f: &File) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = f.metadata().ok()?;
    Some((m.dev(), m.ino()))
}

/// NTFS: volume serial number + 64-bit file index (`GetFileInformationByHandle`).
#[cfg(windows)]
pub(crate) fn identity_of(f: &File) -> Option<(u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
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
    fn long_names_leave_room_for_the_counter() {
        let name = format!("{}.pdf", "ğ".repeat(125));
        let c = candidate_name(&name, 12);
        assert!(c.len() <= 255 && c.ends_with("ğ (12).pdf"), "{c}");
        let c = candidate_name(&"a".repeat(255), 1);
        assert!(c.len() == 255 && c.ends_with("a (1)"), "{c}");
        // Nothing before the last dot but the name itself.
        let c = candidate_name(&format!("a.{}", "b".repeat(253)), 1);
        assert!(c.len() == 255 && c.ends_with("b (1)"), "{c}");
    }

    #[test]
    fn saved_names_show_the_real_extension() {
        let table = [
            ("rapor.pdf", "rapor.pdf"),
            ("Çağrı ödevi (2).docx", "Çağrı ödevi (2).docx"),
            (&format!("Fatura.pdf{}.exe", " ".repeat(80)), "Fatura.pdf .exe"),
            (
                &format!("Fatura.pdf{}.exe", "\u{A0}\u{2003}\u{3000}".repeat(20)),
                "Fatura.pdf .exe",
            ),
            (".zshenv", "_zshenv"),
            ("\u{200B}.zshenv", "_zshenv"),
            ("..a", "_.a"),
            ("rapor\u{200E}fdp.\u{200F}exe", "raporfdp.exe"),
            ("a\u{61C}b\u{AD}c\u{FEFF}.txt", "abc.txt"),
            // NFD in, NFC out.
            ("s\u{327}ag\u{306}ı.txt", "şağı.txt"),
            ("CO\u{200B}N.txt", "_CON.txt"),
            ("a.\u{200B}", "a"),
            ("\u{200B}\u{200D}", "dosya"),
            ("日本語.txt", "日本語.txt"),
        ];
        for (signed, saved) in table {
            assert_eq!(saved_name(signed).unwrap(), saved, "{signed:?}");
        }
        for bad in ["../x", "CON", "a\u{202E}b", "a/b", ""] {
            assert!(saved_name(bad).is_err(), "{bad:?}");
        }
    }

    proptest::proptest! {
        #[test]
        fn saved_names_are_safe_and_stable(
            name in proptest::prop_oneof!["\\PC{0,90}", "[a. \u{200B}\u{200E}\u{A0}\u{2800}\u{301}\u{327}CONs(1)ı\u{958}]{0,120}"]
        ) {
            if let Ok(saved) = saved_name(&name) {
                proptest::prop_assert_eq!(guide_crypto::safe_file_name(&saved), Ok(saved.clone()));
                proptest::prop_assert_eq!(saved_name(&saved).unwrap(), saved.clone());
                proptest::prop_assert!(!saved.starts_with('.') && !saved.contains("  "));
                proptest::prop_assert!(!saved.chars().any(is_invisible));
                for k in [1, 9_999] {
                    proptest::prop_assert!(candidate_name(&saved, k).len() <= 255);
                }
            } else {
                proptest::prop_assert!(guide_crypto::safe_file_name(&name).is_err());
            }
        }
    }

    fn refused(_: &Path, _: &Path) -> std::io::Result<()> {
        Err(ErrorKind::Unsupported.into())
    }

    /// A destination with `a.txt` in it, and a temp file holding `yeni`.
    fn waiting(tag: &str) -> (PathBuf, PathBuf) {
        let d = tdir(tag);
        std::fs::write(d.join("a.txt"), b"eski").unwrap();
        let (tmp, mut f) = create_temp_in(&d, "x").unwrap();
        f.write_all(b"yeni").unwrap();
        f.sync_all().unwrap();
        (d, tmp)
    }

    #[test]
    fn without_links_the_file_is_renamed_or_copied_and_never_overwrites() {
        for (rename, copies) in [(STEPS.rename, 0), (refused as fn(&Path, &Path) -> _, 1)] {
            let (d, tmp) = waiting("fat");
            let steps = Steps { link: refused, rename };
            let mut announced = vec![];
            let p = publish_as(&tmp, &d, "a.txt", &steps, &mut |path, id| {
                assert_eq!(std::fs::metadata(path)?.len(), 0);
                announced.push((path.to_owned(), id));
                Ok(())
            })
            .unwrap();
            assert_eq!(p.path, d.join("a (1).txt"));
            assert_eq!(std::fs::read(&p.path).unwrap(), b"yeni");
            assert_eq!(std::fs::read(d.join("a.txt")).unwrap(), b"eski");
            assert_eq!(announced.len(), copies);
            assert_eq!(tmp.exists(), copies == 1);
            // The mark is on the published file, whichever way it got there.
            #[cfg(target_os = "macos")]
            assert!(quarantine(&p.path).is_some());
            let hash = guide_crypto::sha256_b64(b"yeni");
            for (path, id) in announced {
                let settle = |id| settle_copy(&path, id, &tmp, 4, &hash);
                assert_eq!(settle(None), Some(p.path.clone()));
                // Not ours: a file that someone else put there since.
                std::fs::write(&path, b"baska").unwrap();
                assert_eq!(settle(Some((0, 0))), None);
                assert!(path.exists());
                // Written into since, or another file that only begins alike: kept.
                for (left, id) in [("baska", id), ("ye", Some((0, 0))), ("", None)] {
                    std::fs::write(&path, left).unwrap();
                    assert_eq!(settle(id), None);
                    assert_eq!(std::fs::read(&path).unwrap(), left.as_bytes());
                }
                // Cut short: the very file, holding the beginning of ours.
                std::fs::write(&path, "ye").unwrap();
                assert_eq!(settle(id), None);
                assert!(!path.exists());
            }
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    #[test]
    fn a_copy_that_cannot_be_journaled_leaves_nothing() {
        let (d, tmp) = waiting("copy-err");
        let steps = Steps {
            link: refused,
            rename: refused,
        };
        let r = publish_as(&tmp, &d, "a.txt", &steps, &mut |_, _| {
            Err(ClientError::Other("günlük".into()))
        });
        assert!(r.is_err());
        assert!(!d.join("a (1).txt").exists() && tmp.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The copy fails, and by then someone else's file has the name.
    #[test]
    fn a_failed_copy_removes_only_its_own_file() {
        let (d, tmp) = waiting("copy-other");
        let steps = Steps {
            link: refused,
            rename: refused,
        };
        let r = publish_as(&tmp, &d, "a.txt", &steps, &mut |path, _| {
            std::fs::rename(path, d.join("tasinan.txt"))?;
            std::fs::write(path, b"baska")?;
            Err(ClientError::Other("günlük".into()))
        });
        assert!(r.is_err());
        assert_eq!(std::fs::read(d.join("a (1).txt")).unwrap(), b"baska");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_folder_is_tried_before_the_download_and_left_clean() {
        let d = tdir("probe");
        assert!(!check_dest_dir(&d).unwrap().copies);
        let steps = Steps {
            link: refused,
            rename: refused,
        };
        assert!(probe(&d, &steps).unwrap());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
        #[cfg(unix)]
        // SAFETY: no arguments, cannot fail. Root may write anywhere.
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o500)).unwrap();
            let e = check_dest_dir(&d).unwrap_err().to_string();
            assert!(e.contains("bu klasöre dosya kaydedilemiyor"), "{e}");
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(target_os = "macos")]
    fn quarantine(p: &Path) -> Option<String> {
        let p = c_path(p).unwrap();
        let mut buf = [0u8; 256];
        let name = c"com.apple.quarantine".as_ptr();
        // SAFETY: valid strings and a buffer of the given length.
        let n = unsafe { libc::getxattr(p.as_ptr(), name, buf.as_mut_ptr().cast(), buf.len(), 0, 0) };
        (n > 0).then(|| String::from_utf8(buf[..n as usize].to_vec()).unwrap())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_published_file_is_quarantined() {
        let (d, tmp) = waiting("mark");
        assert_eq!(quarantine(&tmp), None);
        let p = publish(&tmp, &d, "a.txt", &mut |_, _| Ok(())).unwrap();
        assert!(p.marked);
        let q = quarantine(&p.path).unwrap();
        let f: Vec<_> = q.split(';').collect();
        assert_eq!((f[0], f[2], f.len()), ("0081", "GUIDE", 4), "{q}");
        assert!(i64::from_str_radix(f[1], 16).unwrap() > 1_700_000_000);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_published_file_carries_the_internet_zone() {
        let (d, tmp) = waiting("mark");
        let p = publish(&tmp, &d, "a.txt", &mut |_, _| Ok(())).unwrap();
        assert!(p.marked);
        let mut stream = p.path.into_os_string();
        stream.push(":Zone.Identifier");
        assert_eq!(
            std::fs::read_to_string(stream).unwrap(),
            "[ZoneTransfer]\r\nZoneId=3\r\n"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// v0.1.1 published under the sender's own name; this version finds that file as well as one
    /// under the saved name.
    #[test]
    fn recovery_finds_the_file_under_either_name() {
        let signed = ".Fatura.pdf   .exe";
        for name in [signed, "_Fatura.pdf .exe"] {
            let (d, tmp) = waiting("either");
            std::fs::hard_link(&tmp, d.join(name)).unwrap();
            assert_eq!(find_published(&tmp, None, None, &d, signed), Some(d.join(name)));
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    /// By hand, for a real file system: `GUIDE_DEST_DIR=/Volumes/X cargo test -p guide-client
    /// real_folder -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn publishing_into_a_real_folder() {
        let d = PathBuf::from(std::env::var_os("GUIDE_DEST_DIR").expect("GUIDE_DEST_DIR"));
        let list = |d: &Path| -> std::collections::BTreeSet<_> {
            std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name()).collect()
        };
        let before = list(&d);
        let dest = check_dest_dir(&d).unwrap();
        println!("{dest:?}");
        assert_eq!(list(&d), before, "the probe leaves nothing");
        let d = dest.dir.join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("a.txt"), b"eski").unwrap();
        for (name, steps) in [
            ("link", STEPS),
            (
                "copy",
                Steps {
                    link: refused,
                    rename: refused,
                },
            ),
        ] {
            let (tmp, mut f) = create_temp_in(&d, name).unwrap();
            f.write_all(b"yeni").unwrap();
            f.sync_all().unwrap();
            drop(f);
            let id = identity(&tmp);
            let link = std::fs::hard_link(&tmp, d.join("deneme"));
            let _ = std::fs::remove_file(d.join("deneme"));
            let mut copied = None;
            let p = publish_as(&tmp, &d, "a.txt", &steps, &mut |_, id| {
                copied = Some(id);
                Ok(())
            })
            .unwrap();
            let kept = copied.map(|id| settle_copy(&p.path, id, &tmp, 4, &guide_crypto::sha256_b64(b"yeni")).is_some());
            println!(
                "{name}: {p:?} hard link: {link:?}, recognized copy: {kept:?}, temp left: {}",
                tmp.exists()
            );
            println!("identities: temp {id:?}, new {copied:?}, final {:?}", identity(&p.path));
            assert_eq!(std::fs::read(&p.path).unwrap(), b"yeni");
            if kept.is_some() {
                File::options().write(true).open(&p.path).unwrap().set_len(2).unwrap();
                settle_copy(&p.path, copied.unwrap(), &tmp, 4, "");
                println!("cut copy removed: {}", !p.path.exists());
            }
            let _ = std::fs::remove_file(&tmp);
        }
        assert_eq!(std::fs::read(d.join("a.txt")).unwrap(), b"eski");
        println!("{:?}", list(&d));
        std::fs::remove_dir_all(&d).unwrap();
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
