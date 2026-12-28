//! Small APFS sparse disk image per run, so `/health/ready` checks a real, mostly empty disk
//! instead of the nearly full development disk (no GUIDE_MIN_FREE_PERCENT override).

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Ctx, R};

pub struct DiskImage {
    pub image: PathBuf,
    pub mount: PathBuf,
    attached: bool,
}

/// Scratch root: `$GUIDE_A8_SCRATCH`, else the system temp dir.
pub fn scratch_root() -> PathBuf {
    std::env::var_os("GUIDE_A8_SCRATCH")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

/// Free bytes on the volume holding `path` (statvfs).
pub fn free_bytes(path: &Path) -> R<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ctx("yol")?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(format!("statvfs {}", path.display()));
    }
    Ok(st.f_bavail as u64 * st.f_frsize as u64)
}

impl DiskImage {
    pub fn create(name: &str) -> R<Self> {
        Self::create_sized(name, "2g")
    }

    /// `size` as hdiutil takes it (`2g`, `3g`, `200m`).
    pub fn create_sized(name: &str, size: &str) -> R<Self> {
        let root = scratch_root().join("guide-a8-images");
        std::fs::create_dir_all(&root).ctx("scratch")?;
        let image = root.join(format!("{name}.sparseimage"));
        let mount = root.join(format!("{name}.mnt"));
        let _ = std::fs::remove_file(&image);
        std::fs::create_dir_all(&mount).ctx("mount dir")?;
        run(Command::new("/usr/bin/hdiutil")
            .args([
                "create", "-ov", "-size", size, "-type", "SPARSE", "-fs", "APFS", "-volname",
            ])
            .arg(name)
            .arg(&image))?;
        run(Command::new("/usr/bin/hdiutil")
            .args(["attach", "-nobrowse", "-mountpoint"])
            .arg(&mount)
            .arg(&image))?;
        Ok(Self {
            image,
            mount,
            attached: true,
        })
    }

    pub fn path(&self) -> &Path {
        &self.mount
    }

    pub fn detach(&mut self) -> R<()> {
        if !self.attached {
            return Ok(());
        }
        let r = run(Command::new("/usr/bin/hdiutil").args(["detach"]).arg(&self.mount)).or_else(|_| {
            run(Command::new("/usr/bin/hdiutil")
                .args(["detach", "-force"])
                .arg(&self.mount))
        });
        self.attached = r.is_err();
        let _ = std::fs::remove_dir(&self.mount);
        let _ = std::fs::remove_file(&self.image);
        r
    }
}

impl Drop for DiskImage {
    fn drop(&mut self) {
        let _ = self.detach();
    }
}

/// hdiutil fails now and then on a busy machine ("Resource busy"): this is the test's own disk, not
/// the product, so it gets three tries. The last error is reported in full.
fn run(c: &mut Command) -> R<()> {
    let mut last = String::new();
    for wait in [0, 2, 5] {
        std::thread::sleep(std::time::Duration::from_secs(wait));
        let out = c.output().ctx("hdiutil")?;
        if out.status.success() {
            return Ok(());
        }
        last = format!(
            "hdiutil {}: {}: {}",
            c.get_args().next().unwrap_or_default().to_string_lossy(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Err(last)
}
