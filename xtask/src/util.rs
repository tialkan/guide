//! Shared helpers: paths, process execution, hashing, the source tree digest, disk guard.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};

/// Exit codes (README "Komut arayüzü"): 1 failed check/test, 2 usage, 3 disk, 4 tool missing.
pub struct Fail {
    pub code: i32,
    pub msg: String,
}

pub type R<T> = Result<T, Fail>;

pub fn fail<T>(code: i32, msg: impl Into<String>) -> R<T> {
    Err(Fail { code, msg: msg.into() })
}

pub trait Ctx<T> {
    fn ctx(self, what: &str) -> R<T>;
}

impl<T, E: std::fmt::Display> Ctx<T> for Result<T, E> {
    fn ctx(self, what: &str) -> R<T> {
        self.map_err(|e| Fail {
            code: 1,
            msg: format!("{what}: {e}"),
        })
    }
}

pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

pub fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root().join("target"))
}

pub fn dist() -> PathBuf {
    root().join("dist")
}

/// `[workspace.package] version` from the root manifest.
pub fn version() -> String {
    let text = std::fs::read_to_string(root().join("Cargo.toml")).unwrap_or_default();
    let mut in_ws = false;
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            in_ws = l == "[workspace.package]";
        } else if in_ws && l.starts_with("version") {
            return l.split('"').nth(1).unwrap_or("0.0.0").to_owned();
        }
    }
    "0.0.0".into()
}

pub fn cargo() -> Command {
    let mut c = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.current_dir(root());
    c
}

pub fn show(c: &Command) -> String {
    let args: Vec<String> = c.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
    format!("{} {}", c.get_program().to_string_lossy(), args.join(" "))
}

/// Run with inherited stdio; non-zero exit → Fail(code 1).
pub fn run(mut c: Command) -> R<()> {
    eprintln!("$ {}", show(&c));
    let st = c.status().ctx(&show(&c))?;
    if st.success() {
        Ok(())
    } else {
        fail(1, format!("{} → {st}", show(&c)))
    }
}

/// Run and capture stdout (stderr inherited).
pub fn output(mut c: Command) -> R<String> {
    let out = c.stderr(Stdio::inherit()).output().ctx(&show(&c))?;
    if !out.status.success() {
        return fail(1, format!("{} → {}", show(&c), out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Capture stdout+stderr, never fails (for diagnostics such as doctor).
pub fn probe(prog: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(prog).args(args).output().ok()?;
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    if out.status.success() {
        Some(s.trim().to_owned())
    } else {
        None
    }
}

pub fn which(prog: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(prog)).find(|p| p.is_file())
}

pub fn need_tool(prog: &str, hint: &str) -> R<PathBuf> {
    which(prog)
        .ok_or(())
        .or_else(|_| fail(4, format!("araç yok: {prog} — {hint}")))
}

pub fn sha256_bytes(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

pub fn sha256_file(p: &Path) -> R<String> {
    let mut f = std::fs::File::open(p).ctx(&p.display().to_string())?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).ctx("okuma")?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

pub fn list_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(p),
                Ok(t) if t.is_file() => out.push(p.strip_prefix(dir).unwrap_or(&p).to_path_buf()),
                _ => {}
            }
        }
    }
    out.sort();
    out
}

/// Same algorithm as `tests/system/src/util.rs::tree_digest` (acceptance `treeDigest`), so a
/// package manifest and an acceptance run can be compared to the same source revision.
pub fn tree_digest() -> R<(String, usize)> {
    tree_digest_of(&root())
}

/// Panel files (`resources`, `public`) count whatever their type: they are compiled into the edge.
fn tree_digest_of(root: &Path) -> R<(String, usize)> {
    let mut lines = vec![];
    let mut roots: Vec<PathBuf> = ["src", "database", "tests", "crates", "resources", "public"]
        .map(PathBuf::from)
        .to_vec();
    roots.retain(|r| root.join(r).exists());
    for top in ["Cargo.toml", "Cargo.lock", "build.rs"] {
        if root.join(top).exists() {
            lines.push(format!("{top}\0{}\n", sha256_file(&root.join(top))?));
        }
    }
    for r in roots {
        for f in list_files(&root.join(&r)) {
            let rel = r.join(&f);
            let s = rel.to_string_lossy();
            let hidden = f.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.'));
            let counted = match r.to_str() {
                Some("resources" | "public") => !hidden,
                _ => [".rs", ".toml", ".sql", ".json"].iter().any(|e| s.ends_with(e)),
            };
            if s.contains("/target/") || !counted {
                continue;
            }
            lines.push(format!("{s}\0{}\n", sha256_file(&root.join(&rel))?));
        }
    }
    lines.sort();
    let mut h = Sha256::new();
    for l in &lines {
        h.update(l.as_bytes());
    }
    Ok((hex::encode(h.finalize()), lines.len()))
}

pub fn free_bytes(p: &Path) -> Option<u64> {
    let mut probe_at = p.to_path_buf();
    while !probe_at.exists() {
        probe_at = probe_at.parent()?.to_path_buf();
    }
    let out = Command::new("df").arg("-k").arg(&probe_at).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().nth(1)?;
    line.split_whitespace().nth(3)?.parse::<u64>().ok().map(|k| k * 1024)
}

pub const MIN_FREE_GB: u64 = 4;

/// Refuse a large build below 4 GB free (operator cleans target dirs; see README).
pub fn disk_guard(what: &str) -> R<()> {
    let t = target_dir();
    let free = free_bytes(&t).unwrap_or(u64::MAX);
    let gb = free as f64 / 1e9;
    eprintln!("disk: {:.1} GB serbest ({}) — {what}", gb, t.display());
    if free < MIN_FREE_GB * 1_000_000_000 {
        return fail(
            3,
            format!(
                "{what}: serbest alan {gb:.1} GB < {MIN_FREE_GB} GB. Temizleyin: `cargo clean --target-dir {}` veya dist/.stage",
                t.display()
            ),
        );
    }
    Ok(())
}

pub fn utc(fmt: &str) -> String {
    probe("date", &["-u", fmt]).unwrap_or_default()
}

pub fn now_rfc3339() -> String {
    utc("+%Y-%m-%dT%H:%M:%SZ")
}

pub fn write(p: &Path, data: impl AsRef<[u8]>) -> R<()> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).ctx(&d.display().to_string())?;
    }
    std::fs::write(p, data).ctx(&p.display().to_string())
}

pub fn write_private(p: &Path, data: impl AsRef<[u8]>) -> R<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).ctx(&d.display().to_string())?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(p)
        .ctx(&p.display().to_string())?;
    f.write_all(data.as_ref()).ctx("yaz")?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).ctx("chmod")
}

pub fn copy_dir(from: &Path, to: &Path) -> R<()> {
    for f in list_files(from) {
        let dst = to.join(&f);
        std::fs::create_dir_all(dst.parent().unwrap()).ctx("mkdir")?;
        std::fs::copy(from.join(&f), &dst).ctx(&f.display().to_string())?;
    }
    Ok(())
}

pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("urandom");
    hex::encode(b)
}

pub fn random_b64(n: usize) -> String {
    let mut b = vec![0u8; n];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("urandom");
    b64(&b)
}

pub fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn human(bytes: u64) -> String {
    if bytes >= 1_000_000 {
        format!("{:.1} MB", bytes as f64 / 1e6)
    } else {
        format!("{:.1} KB", bytes as f64 / 1e3)
    }
}

pub fn host_triple() -> &'static str {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "x86_64-apple-darwin"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "aarch64-unknown-linux-gnu"
    } else {
        "x86_64-unknown-linux-gnu"
    }
}

pub fn read_json(p: &Path) -> Option<serde_json::Value> {
    serde_json::from_str(&std::fs::read_to_string(p).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_digest_covers_the_panel_files() {
        let dir = std::env::temp_dir().join(format!("xtask-digest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let put = |path: &str, text: &str| {
            let path = dir.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        let digest = || tree_digest_of(&dir).unwrap_or_else(|_| panic!("digest"));
        put("src/lib.rs", "a");
        let mut last = digest();
        for (path, text) in [
            ("resources/views/panel/login.html", "a"),
            ("resources/views/panel/login.html", "b"),
            ("public/assets/guide.css", "a"),
            ("public/assets/textures/zemin.webp", "a"),
        ] {
            put(path, text);
            let now = digest();
            assert_ne!(now.0, last.0, "{path}");
            last = now;
        }
        put("public/.DS_Store", "a");
        put("src/notes.md", "a");
        assert_eq!(digest(), last, "neither is part of the build");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
