//! Hashing, synthetic data and small helpers.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::{Ctx, R};

/// Streamed SHA-256 (hex) of a file.
pub fn sha256_file(p: &Path) -> R<String> {
    let mut f = std::fs::File::open(p).ctx(&format!("aç {}", p.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).ctx("oku")?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Independent check with the system tool `/usr/bin/shasum -a 256`.
pub fn shasum_tool(p: &Path) -> R<String> {
    let out = std::process::Command::new("/usr/bin/shasum")
        .arg("-a")
        .arg("256")
        .arg(p)
        .output()
        .ctx("shasum")?;
    if !out.status.success() {
        return Err(format!("shasum çıkış {}", out.status));
    }
    let s = String::from_utf8_lossy(&out.stdout);
    s.split_whitespace()
        .next()
        .map(str::to_owned)
        .ok_or_else(|| "shasum çıktısı boş".into())
}

/// Deterministic synthetic bytes: block i = SHA-256(seed_le || i_le), streamed to disk.
pub fn write_synthetic(p: &Path, seed: u64, size: u64) -> R<()> {
    let f = std::fs::File::create(p).ctx("oluştur")?;
    let mut w = std::io::BufWriter::with_capacity(1 << 20, f);
    let (mut left, mut i) = (size, 0u64);
    while left > 0 {
        let mut h = Sha256::new();
        h.update(seed.to_le_bytes());
        h.update(i.to_le_bytes());
        let block = h.finalize();
        let n = left.min(32) as usize;
        w.write_all(&block[..n]).ctx("yaz")?;
        left -= n as u64;
        i += 1;
    }
    w.flush().ctx("flush")?;
    w.into_inner().map_err(|e| e.to_string())?.sync_all().ctx("fsync")
}

pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

pub fn stamp() -> String {
    let t = time::OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        t.year(),
        t.month() as u8,
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

pub fn free_port() -> R<u16> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").ctx("port")?;
    Ok(l.local_addr().ctx("port")?.port())
}

pub fn random_secret() -> String {
    let mut b = [0u8; 24];
    let mut f = std::fs::File::open("/dev/urandom").expect("urandom");
    f.read_exact(&mut b).expect("urandom");
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Files below `dir` (recursive), as relative paths.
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

/// Source tree digest (no VCS in this workspace): SHA-256 over sorted "path\0sha\n" lines of
/// the sources that make up the system under test. Same algorithm as
/// `xtask/src/util.rs::tree_digest_of`; panel files (`resources`, `public`) count whatever their
/// type: they are compiled into the edge. So does `ops`: the edge package carries it.
pub fn tree_digest(root: &Path) -> R<(String, usize)> {
    let mut lines = vec![];
    let mut roots: Vec<PathBuf> = ["src", "database", "tests", "crates", "resources", "public", "ops"]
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
                Some("resources" | "public" | "ops") => !hidden,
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

/// SELECT-only SQL (no `-readonly`: a cleanly closed WAL db has no -shm and read-only mode cannot create it) through the system `sqlite3` tool (independent of the edge code).
pub fn sql(db: &Path, q: &str) -> R<String> {
    let out = std::process::Command::new("/usr/bin/sqlite3")
        .arg(db)
        .arg(q)
        .output()
        .ctx("sqlite3")?;
    if !out.status.success() {
        return Err(format!("sqlite3: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Same tree and value as in `xtask/src/util.rs`: the two copies must not drift.
    #[test]
    fn tree_digest_matches_xtask() {
        let dir = std::env::temp_dir().join(format!("a8-digest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (path, text) in [
            ("src/lib.rs", "a"),
            ("src/notes.md", "a"),
            ("resources/views/panel/login.html", "b"),
            ("public/assets/guide.css", "a"),
            ("public/assets/textures/zemin.webp", "a"),
            ("public/.DS_Store", "a"),
            ("ops/install.sh", "a"),
        ] {
            let path = dir.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let digest = tree_digest(&dir).unwrap();
        assert_eq!(
            digest.0,
            "b8f94d846602dcd70911e5d71cecfd420332c0d6ac17e69b7ff33dc61897fbc3"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
