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

/// `cargo <sub> --locked`: every build, test and package uses exactly the committed Cargo.lock.
pub fn cargo(sub: &str) -> Command {
    let mut c = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.current_dir(root()).args([sub, "--locked"]);
    c
}

/// A path to `target` without the home directory in it.
fn neutral_link(name: &str, target: &Path) -> R<PathBuf> {
    let id = sha256_bytes(target.display().to_string().as_bytes());
    let link = std::env::temp_dir().join(format!("guide-{name}-{}", &id[..8]));
    let _ = std::fs::remove_file(&link);
    // Fails if the name still exists: a link this user cannot remove is never followed.
    std::os::unix::fs::symlink(target, &link).ctx(&link.display().to_string())?;
    Ok(link)
}

/// `cargo <sub>` for binaries that leave this machine: no home directory, registry or checkout path
/// in the binary. rustc and the C compilers (aws-lc keeps `__FILE__`) get a prefix map. Crates also
/// store `CARGO_MANIFEST_DIR` as text (`laravel::embed!`), which no compiler flag rewrites, so cargo
/// sees the checkout and CARGO_HOME through links outside the home directory.
///
/// `--config` rather than `RUSTFLAGS`, which would replace every per-target flag.
pub fn dist_cargo(sub: &str, triple: &str, rustflags: &[&str]) -> R<Command> {
    let home = std::env::var("HOME").ctx("HOME")?;
    let cargo_home = std::env::var("CARGO_HOME").unwrap_or_else(|_| format!("{home}/.cargo"));
    let source_link = neutral_link("kaynak", &root())?;
    let cargo_link = neutral_link("cargo", Path::new(&cargo_home))?;
    // The last matching prefix wins.
    let map: Vec<String> = [
        (Path::new(&home), "/ev"),
        (Path::new(&cargo_home), "/cargo"),
        (&cargo_link, "/cargo"),
        (&root(), "/guide"),
        (&source_link, "/guide"),
        (&target_dir(), "/guide/target"),
    ]
    .iter()
    .map(|(from, to)| format!("prefix-map={}={to}", from.display()))
    .collect();
    let flags: Vec<String> = rustflags
        .iter()
        .map(|f| f.to_string())
        .chain(
            map.iter()
                .map(|m| format!("--remap-path-{}", m.replacen("prefix-map", "prefix", 1))),
        )
        .collect();
    let cflags: Vec<String> = map.iter().map(|m| format!("-ffile-{m}")).collect();
    let mut c = cargo(sub);
    c.arg("--manifest-path")
        .arg(source_link.join("Cargo.toml"))
        .arg("--config")
        .arg(format!(
            "target.{triple}.rustflags={}",
            serde_json::to_string(&flags).ctx("rustflags")?
        ))
        .env("CARGO_HOME", cargo_link)
        .env(format!("CFLAGS_{}", triple.replace('-', "_")), cflags.join(" "));
    Ok(c)
}

/// Paths of the build machine left in a binary (user name leak, machine-bound build).
pub fn builder_path(data: &[u8]) -> Option<String> {
    let home = std::env::var("HOME").unwrap_or_default();
    let mut needles = vec!["/Users/".to_owned(), root().display().to_string()];
    if home.len() > 1 {
        needles.push(format!("{home}/"));
    }
    let i = needles
        .iter()
        .find_map(|n| data.windows(n.len()).position(|w| w == n.as_bytes()))?;
    let end = data[i..]
        .iter()
        .take(120)
        .position(|b| !b.is_ascii_graphic())
        .unwrap_or(120);
    Some(String::from_utf8_lossy(&data[i..(i + end).min(data.len())]).into_owned())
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
/// So does `ops`: the edge package carries it and its scripts run as root.
fn tree_digest_of(root: &Path) -> R<(String, usize)> {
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

pub const TREE_ALGORITHM: &str = "sha256 over sorted path+sha256 of src, crates, tests, database, resources, public, ops, Cargo.*, build.rs (tests/system tree_digest)";

fn git(dir: &Path, args: &[&str], stdin: Option<Vec<u8>>) -> R<Vec<u8>> {
    let mut c = Command::new("git");
    c.arg("-C")
        .arg(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = c.spawn().ctx("git")?;
    let mut to = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        to.write_all(&stdin.unwrap_or_default())
    });
    let out = child.wait_with_output().ctx("git")?;
    let _ = writer.join();
    if !out.status.success() {
        return fail(1, format!("{} → {}", show(&c), out.status));
    }
    Ok(out.stdout)
}

/// Commit whose content the working tree holds byte for byte. `git status` alone is not enough: it
/// normalises line endings, so a CRLF copy of an LF file looks clean and still changes the package.
pub fn source_commit(dir: &Path) -> R<String> {
    let dirty = git(dir, &["status", "--porcelain"], None)?;
    if !dirty.is_empty() {
        return fail(
            1,
            format!(
                "git ağacı temiz değil; önce işleyin ya da geri alın:\n{}",
                String::from_utf8_lossy(&dirty).trim_end()
            ),
        );
    }
    let list = git(dir, &["ls-files", "-s", "-z"], None)?;
    let list = String::from_utf8_lossy(&list);
    // `<mode> <blob> <stage>\t<path>`; only regular files (100644, 100755) have comparable bytes.
    let files: Vec<(&str, &str)> = list
        .split('\0')
        .filter(|l| l.starts_with("100"))
        .filter_map(|l| l.split_once('\t'))
        .filter_map(|(meta, path)| Some((meta.split(' ').nth(1)?, path)))
        .collect();
    let paths: String = files.iter().map(|(_, p)| format!("{p}\n")).collect();
    let now = git(
        dir,
        &["hash-object", "--no-filters", "--stdin-paths"],
        Some(paths.into_bytes()),
    )?;
    let now = String::from_utf8_lossy(&now);
    let hashes: Vec<&str> = now.lines().collect();
    if hashes.len() != files.len() {
        return fail(1, "git hash-object eksik yanıt verdi");
    }
    let differing: Vec<&str> = files
        .iter()
        .zip(hashes)
        .filter(|((blob, _), now)| blob != now)
        .map(|((_, path), _)| *path)
        .collect();
    if !differing.is_empty() {
        return fail(
            1,
            format!(
                "dosya baytları git içeriğinden farklı (satır sonu olabilir): {}. Dosyayı silip `git checkout -- <dosya>` ile yeniden çıkarın",
                differing.join(", ")
            ),
        );
    }
    let head = git(dir, &["rev-parse", "HEAD"], None)?;
    Ok(String::from_utf8_lossy(&head).trim().to_owned())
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
        // Same tree and value as `tests/system/src/util.rs`: the two copies must not drift.
        put("ops/install.sh", "a");
        assert_ne!(digest().0, last.0, "ops/");
        last = digest();
        assert_eq!(
            last.0,
            "b8f94d846602dcd70911e5d71cecfd420332c0d6ac17e69b7ff33dc61897fbc3"
        );
        put("public/.DS_Store", "a");
        put("src/notes.md", "a");
        assert_eq!(digest(), last, "neither is part of the build");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn packaging_stops_on_a_line_ending_change_git_status_hides() {
        let dir = std::env::temp_dir().join(format!("xtask-git-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let st = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .output()
                .unwrap();
            assert!(st.status.success(), "{args:?}: {}", String::from_utf8_lossy(&st.stderr));
            st.stdout
        };
        git(&["init", "-q"]);
        std::fs::write(dir.join(".gitattributes"), "* text=auto eol=lf\n").unwrap();
        std::fs::write(dir.join("lisans ş.txt"), "bir\niki\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-qm", "ilk"]);
        let commit = source_commit(&dir).unwrap_or_else(|f| panic!("{}", f.msg));
        assert_eq!(commit.len(), 40);

        std::fs::write(dir.join("lisans ş.txt"), "bir\r\niki\r\n").unwrap();
        git(&["add", "."]);
        assert!(git(&["status", "--porcelain"]).is_empty(), "git farkı gösteriyor");
        let e = source_commit(&dir).expect_err("satır sonu farkı geçti");
        assert!(e.code == 1 && e.msg.contains("lisans ş.txt"), "{}", e.msg);

        std::fs::write(dir.join("lisans ş.txt"), "bir\niki\n").unwrap();
        std::fs::write(dir.join("yeni.rs"), "").unwrap();
        assert!(source_commit(&dir).err().unwrap().msg.contains("yeni.rs"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn builder_paths_are_found_and_remapped() {
        assert!(builder_path(b"\0/cargo/registry/src/x.rs\0/guide/src/lib.rs\0").is_none());
        let found = builder_path(b"\x7fELF\0/Users/biri/.cargo/registry/src/x.rs\0").unwrap();
        assert_eq!(found, "/Users/biri/.cargo/registry/src/x.rs");
        assert!(builder_path(format!("a\0{}/src/lib.rs\0", root().display()).as_bytes()).is_some());

        let c = dist_cargo("build", "a-b", &["-C", "x"]).unwrap_or_else(|f| panic!("{}", f.msg));
        let args: Vec<_> = c.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(args[..3], ["build", "--locked", "--manifest-path"]);
        let manifest = Path::new(&args[3]);
        assert!(
            builder_path(args[3].as_bytes()).is_none() && manifest.exists(),
            "{}",
            args[3]
        );
        let flags: Vec<String> = serde_json::from_str(args[5].strip_prefix("target.a-b.rustflags=").unwrap()).unwrap();
        assert_eq!(flags[..2], ["-C", "x"]);
        assert!(flags.contains(&format!("--remap-path-prefix={}=/guide", root().display())));
        let env = |k: &str| {
            c.get_envs()
                .find(|(n, _)| *n == k)
                .unwrap()
                .1
                .unwrap()
                .to_string_lossy()
                .into_owned()
        };
        assert!(env("CFLAGS_a_b").contains(&format!("-ffile-prefix-map={}=/guide", root().display())));
        assert!(builder_path(env("CARGO_HOME").as_bytes()).is_none());
    }

    /// CI and xtask must build what Cargo.lock says, with actions that cannot be moved.
    #[test]
    fn workflows_pin_actions_and_the_lock_file() {
        let show = show(&cargo("build"));
        assert!(show.ends_with("build --locked"), "{show}");
        let dir = root().join(".github/workflows");
        let mut uses = 0;
        for f in list_files(&dir) {
            let text = std::fs::read_to_string(dir.join(&f)).unwrap();
            for (i, line) in text.lines().enumerate() {
                let at = format!("{}:{}: {line}", f.display(), i + 1);
                let code = line.split(" #").next().unwrap().trim();
                if let Some((_, action)) = code.split_once("uses: ") {
                    uses += 1;
                    let pin = action.split_once('@').map(|(_, p)| p).unwrap_or("");
                    assert!(pin.len() == 40 && pin.bytes().all(|b| b.is_ascii_hexdigit()), "{at}");
                }
                for sub in ["build", "check", "clippy", "install", "run", "test", "tree"] {
                    if code.contains(&format!("cargo {sub} ")) {
                        assert!(code.contains("--locked"), "{at}");
                    }
                }
            }
        }
        assert!(uses > 0);
        let alias = std::fs::read_to_string(root().join(".cargo/config.toml")).unwrap();
        assert!(alias.contains("run -q --locked -p xtask"));
    }
}
