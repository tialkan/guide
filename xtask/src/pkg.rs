//! package:edge, package:desktop, licences + CycloneDX SBOM from `cargo metadata`, content audit,
//! .deb writer (ar + tar, no dpkg-deb needed), dist/SHA256SUMS and dist/MANIFEST.json.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use crate::util::*;

const EDGE_TARGETS: [(&str, &str, &str); 2] = [
    ("aarch64-unknown-linux-gnu.2.36", "aarch64-unknown-linux-gnu", "arm64"),
    ("x86_64-unknown-linux-gnu.2.36", "x86_64-unknown-linux-gnu", "amd64"),
];
const LINUX_DESKTOP: (&str, &str) = ("x86_64-unknown-linux-gnu.2.35", "x86_64-unknown-linux-gnu");
const WINDOWS: &str = "x86_64-pc-windows-gnu";

fn stage() -> PathBuf {
    dist().join(".stage")
}

/// `cargo [zigbuild] build --release -p <pkg> --bin <bin> [--target <spec>]` → binary path.
fn build_bin(pkg: &str, bin: &str, spec: Option<&str>, triple: Option<&str>, zig: bool) -> R<PathBuf> {
    disk_guard(&format!("{bin} {}", spec.unwrap_or("host")))?;
    let mut c = cargo();
    c.arg(if zig { "zigbuild" } else { "build" })
        .args(["--release", "-p", pkg, "--bin", bin]);
    if let Some(s) = spec {
        c.args(["--target", s]);
    }
    run(c)?;
    let mut p = target_dir();
    if let Some(t) = triple {
        p = p.join(t);
    }
    let exe = if triple.is_some_and(|t| t.contains("windows")) {
        format!("{bin}.exe")
    } else {
        bin.to_owned()
    };
    let p = p.join("release").join(exe);
    if !p.exists() {
        return fail(1, format!("ikili yok: {}", p.display()));
    }
    Ok(p)
}

fn copy_exec(from: &Path, to: &Path) -> R<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(to.parent().unwrap()).ctx("mkdir")?;
    std::fs::copy(from, to).ctx(&from.display().to_string())?;
    std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o755)).ctx("chmod")
}

fn fresh(dir: &Path) -> R<()> {
    if dir.exists() {
        std::fs::remove_dir_all(dir).ctx(&dir.display().to_string())?;
    }
    std::fs::create_dir_all(dir).ctx(&dir.display().to_string())
}

/// Highest `GLIBC_x.y` symbol version referenced by an ELF (from its bytes; minimum glibc).
pub fn max_glibc(bin: &Path) -> Option<String> {
    let data = std::fs::read(bin).ok()?;
    let mut best: Option<(u32, u32)> = None;
    let pat = b"GLIBC_2.";
    let mut i = 0;
    while let Some(off) = data[i..].windows(pat.len()).position(|w| w == pat) {
        let start = i + off + pat.len();
        let digits: String = data[start..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .map(|&b| b as char)
            .collect();
        if let Ok(minor) = digits.parse::<u32>() {
            best = best.max(Some((2, minor)));
        }
        i = start;
    }
    best.map(|(a, b)| format!("{a}.{b}"))
}

fn elf_needed(bin: &Path) -> Vec<String> {
    probe("objdump", &["-p", &bin.to_string_lossy()])
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("NEEDED").map(|s| s.trim().to_owned()))
        .collect()
}

fn macos_minos(bin: &Path) -> Option<String> {
    let out = probe("otool", &["-l", &bin.to_string_lossy()])?;
    out.lines()
        .map(str::trim)
        .find(|l| l.starts_with("minos "))
        .map(|l| l[6..].trim().to_owned())
}

/// PE optional header: (MajorOperatingSystemVersion.minor, MajorSubsystemVersion.minor).
fn pe_versions(bin: &Path) -> Option<(String, String)> {
    let d = std::fs::read(bin).ok()?;
    let pe = u32::from_le_bytes(d.get(0x3c..0x40)?.try_into().ok()?) as usize;
    let opt = pe + 4 + 20;
    let u16at = |o: usize| u16::from_le_bytes([d[opt + o], d[opt + o + 1]]);
    Some((
        format!("{}.{}", u16at(40), u16at(42)),
        format!("{}.{}", u16at(48), u16at(50)),
    ))
}

// ---------------------------------------------------------------- licences + SBOM

struct Crate {
    name: String,
    version: String,
    license: String,
    source: String,
    dir: PathBuf,
    license_file: Option<String>,
}

fn lock_checksums() -> BTreeMap<(String, String), String> {
    let text = std::fs::read_to_string(root().join("Cargo.lock")).unwrap_or_default();
    let mut out = BTreeMap::new();
    let (mut name, mut ver) = (String::new(), String::new());
    for l in text.lines() {
        if l == "[[package]]" {
            name.clear();
            ver.clear();
        } else if let Some(v) = l.strip_prefix("name = ") {
            name = v.trim_matches('"').into();
        } else if let Some(v) = l.strip_prefix("version = ") {
            ver = v.trim_matches('"').into();
        } else if let Some(v) = l.strip_prefix("checksum = ") {
            out.insert((name.clone(), ver.clone()), v.trim_matches('"').to_owned());
        }
    }
    out
}

/// Normal (non-dev, non-build) dependency closure of `roots` for one target triple.
fn closure(triple: &str, roots: &[&str]) -> R<Vec<Crate>> {
    let mut c = cargo();
    c.args([
        "metadata",
        "--format-version",
        "1",
        "--locked",
        "--filter-platform",
        triple,
    ]);
    let meta: Value = serde_json::from_str(&output(c)?).ctx("cargo metadata")?;
    let pkgs: BTreeMap<String, &Value> = meta["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["id"].as_str().unwrap().to_owned(), p))
        .collect();
    let nodes: BTreeMap<String, &Value> = meta["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["id"].as_str().unwrap().to_owned(), n))
        .collect();
    let mut todo: Vec<String> = pkgs
        .iter()
        .filter(|(_, p)| p["source"].is_null() && roots.contains(&p["name"].as_str().unwrap()))
        .map(|(id, _)| id.clone())
        .collect();
    let mut seen = BTreeSet::new();
    while let Some(id) = todo.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        for d in nodes[&id]["deps"].as_array().unwrap() {
            if d["dep_kinds"].as_array().unwrap().iter().any(|k| k["kind"].is_null()) {
                todo.push(d["pkg"].as_str().unwrap().to_owned());
            }
        }
    }
    Ok(seen
        .iter()
        .map(|id| {
            let p = pkgs[id];
            Crate {
                name: p["name"].as_str().unwrap().into(),
                version: p["version"].as_str().unwrap().into(),
                license: p["license"].as_str().unwrap_or("BİLİNMİYOR").into(),
                source: p["source"].as_str().unwrap_or("çalışma alanı").into(),
                dir: Path::new(p["manifest_path"].as_str().unwrap())
                    .parent()
                    .unwrap()
                    .to_path_buf(),
                license_file: p["license_file"].as_str().map(str::to_owned),
            }
        })
        .collect())
}

/// LICENSES/THIRD-PARTY.md + licence texts, and a CycloneDX 1.5 JSON SBOM.
fn licences_and_sbom(triple: &str, roots: &[&str], component: &str, lic_dir: &Path, sbom: &Path) -> R<(usize, usize)> {
    let crates = closure(triple, roots)?;
    let sums = lock_checksums();
    fresh(lic_dir)?;
    for f in ["LICENSE", "LICENSE.tr.md", "NOTICE.md"] {
        std::fs::copy(root().join(f), lic_dir.join(f)).ctx(f)?;
    }
    let mut md = format!(
        "# Üçüncü taraf bileşenler — {component} ({triple})\n\nKaynak: `cargo metadata --filter-platform {triple}`, yalnız normal bağımlılıklar (geliştirme/derleme bağımlılıkları dağıtıma girmez).\n\
         GUIDE çalışma alanı crate'leri: EUPL-1.2 (Cargo.toml `license`; metin: bu dizindeki LICENSE; bildirimler: NOTICE.md).\n\n| Crate | Sürüm | Lisans | Lisans metni |\n|---|---|---|---|\n"
    );
    let mut missing = 0;
    let mut components = vec![];
    for c in &crates {
        let mut files = vec![];
        if c.source != "çalışma alanı" {
            let mut names: Vec<String> = std::fs::read_dir(&c.dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            for n in names {
                let u = n.to_uppercase();
                if ["LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT"]
                    .iter()
                    .any(|p| u.starts_with(p))
                    && c.dir.join(&n).is_file()
                {
                    files.push(n);
                }
            }
            if let Some(lf) = &c.license_file
                && !files.contains(lf)
                && c.dir.join(lf).is_file()
            {
                files.push(lf.clone());
            }
            let sub = lic_dir.join(format!("{}-{}", c.name, c.version));
            for f in &files {
                let dst = sub.join(Path::new(f).file_name().unwrap());
                std::fs::create_dir_all(&sub).ctx("mkdir")?;
                std::fs::copy(c.dir.join(f), dst).ctx(f)?;
            }
            if files.is_empty() {
                missing += 1;
            }
        }
        let text = if c.source == "çalışma alanı" {
            "proje (EUPL-1.2)".to_owned()
        } else if files.is_empty() {
            "crate içinde yok (SPDX ifadesi geçerli)".into()
        } else {
            format!("{}-{}/", c.name, c.version)
        };
        md.push_str(&format!("| {} | {} | {} | {} |\n", c.name, c.version, c.license, text));
        let purl = format!("pkg:cargo/{}@{}", c.name, c.version);
        let mut comp = json!({"type": "library", "bom-ref": purl, "name": c.name, "version": c.version, "purl": purl,
            "licenses": [{"expression": c.license}]});
        if let Some(sum) = sums.get(&(c.name.clone(), c.version.clone())) {
            comp["hashes"] = json!([{"alg": "SHA-256", "content": sum}]);
        }
        if c.source == "çalışma alanı" {
            comp["type"] = json!("application");
        }
        components.push(comp);
    }
    md.push_str(&format!(
        "\nToplam {} crate; lisans metni crate içinde bulunmayan: {missing}.\n",
        crates.len()
    ));
    write(&lic_dir.join("THIRD-PARTY.md"), md)?;
    let tree = tree_digest()?.0;
    let serial = sha256_bytes(format!("{component}{triple}{tree}").as_bytes());
    let bom = json!({
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}-{}-{}-{}-{}", &serial[0..8], &serial[8..12], &serial[12..16], &serial[16..20], &serial[20..32]),
        "version": 1,
        "metadata": {"timestamp": now_rfc3339(), "tools": [{"vendor": "GUIDE", "name": "cargo xtask (cargo metadata)", "version": version()}],
            "component": {"type": "application", "bom-ref": format!("guide/{component}"), "name": component, "version": version(),
                "properties": [{"name": "guide:target", "value": triple}, {"name": "guide:treeDigest", "value": tree}]}},
        "components": components,
    });
    write(sbom, serde_json::to_string_pretty(&bom).unwrap())?;
    Ok((crates.len(), missing))
}

// ---------------------------------------------------------------- content audit

const FORBIDDEN_EXT: [&str; 13] = [
    ".key",
    ".p12",
    ".pfx",
    ".sqlite",
    ".sqlite-wal",
    ".sqlite-shm",
    ".db",
    ".log",
    ".pdf",
    ".gbk",
    ".jsonl",
    ".csr",
    ".pem",
];
const FORBIDDEN_DIRS: [&str; 7] = [
    "profiles",
    "storage",
    ".guide-dev",
    "ca-offline",
    "checkpoints",
    "keys",
    "artifacts",
];

/// A real PEM private key block: BEGIN line with "PRIVATE KEY", newline, ≥ 40 base64 chars.
/// (Binaries contain the bare label as a string constant; that alone is not a key.)
pub fn has_private_key(data: &[u8]) -> bool {
    let begin = b"-----BEGIN ";
    let mut i = 0;
    while let Some(off) = data[i..].windows(begin.len()).position(|w| w == begin) {
        let s = i + off + begin.len();
        let Some(end) = data[s..].iter().take(64).position(|&b| b == b'-') else {
            i = s;
            continue;
        };
        let label = &data[s..s + end];
        let after = s + end;
        if label.ends_with(b"PRIVATE KEY") && data[after..].starts_with(b"-----") {
            let mut j = after + 5;
            while j < data.len() && (data[j] == b'\r' || data[j] == b'\n') {
                j += 1;
            }
            let run = data[j..]
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric() || **b == b'+' || **b == b'/' || **b == b'=')
                .count();
            if j > after + 5 && run >= 40 {
                return true;
            }
        }
        i = s;
    }
    false
}

pub fn audit_dir(dir: &Path) -> Vec<String> {
    let mut v = vec![];
    for f in list_files(dir) {
        let s = f.to_string_lossy().to_string();
        let name = f.file_name().unwrap().to_string_lossy().to_lowercase();
        if FORBIDDEN_EXT.iter().any(|e| name.ends_with(e)) {
            v.push(format!("{s}: yasak dosya türü"));
        }
        if name == ".env" || (name.starts_with(".env.") && !name.ends_with(".example")) || name.ends_with(".env") {
            v.push(format!("{s}: ortam/sır dosyası"));
        }
        if name == ".ds_store" || name.starts_with("._") {
            v.push(format!("{s}: macOS meta dosyası"));
        }
        if f.components()
            .any(|c| FORBIDDEN_DIRS.contains(&c.as_os_str().to_string_lossy().as_ref()))
        {
            v.push(format!("{s}: yasak dizin (profil/DB/anahtar/kanıt)"));
        }
        if let Ok(data) = std::fs::read(dir.join(&f))
            && has_private_key(&data)
        {
            v.push(format!("{s}: PEM özel anahtar bloğu içeriyor"));
        }
    }
    v
}

fn extract(archive: &Path, into: &Path) -> R<()> {
    fresh(into)?;
    let name = archive.to_string_lossy();
    if name.ends_with(".tar.gz") {
        let mut c = Command::new("tar");
        c.arg("-xzf").arg(archive).arg("-C").arg(into);
        run(c)
    } else if name.ends_with(".zip") {
        let mut c = Command::new("ditto");
        c.args(["-x", "-k"]).arg(archive).arg(into);
        run(c)
    } else if name.ends_with(".deb") {
        let members = read_ar(&std::fs::read(archive).ctx("deb")?)?;
        for (n, data) in members {
            if n.starts_with("data.tar") || n.starts_with("control.tar") {
                let tmp = into.join(format!(".{n}"));
                write(&tmp, data)?;
                let sub = into.join(n.split('.').next().unwrap());
                std::fs::create_dir_all(&sub).ctx("mkdir")?;
                let mut c = Command::new("tar");
                c.arg("-xzf").arg(&tmp).arg("-C").arg(&sub);
                run(c)?;
                std::fs::remove_file(tmp).ctx("rm")?;
            }
        }
        Ok(())
    } else {
        fail(2, format!("desteklenmeyen arşiv: {name}"))
    }
}

/// Extract and audit; Err lists violations.
pub fn audit_archive(archive: &Path) -> R<usize> {
    let dir = stage().join("audit").join(archive.file_name().unwrap());
    extract(archive, &dir)?;
    let files = list_files(&dir).len();
    let v = audit_dir(&dir);
    std::fs::remove_dir_all(&dir).ok();
    if v.is_empty() {
        println!(
            "içerik denetimi geçti: {} ({files} dosya; CA/test anahtarı, .env, profil, DB, log, PDF yok)",
            archive.file_name().unwrap().to_string_lossy()
        );
        Ok(files)
    } else {
        fail(
            1,
            format!("{} içerik denetimi BAŞARISIZ:\n  {}", archive.display(), v.join("\n  ")),
        )
    }
}

pub fn audit_cmd(args: &[String]) -> R<()> {
    if args.is_empty() {
        return fail(2, "kullanım: cargo xtask audit:package <arşiv>...");
    }
    for a in args {
        audit_archive(Path::new(a))?;
    }
    Ok(())
}

/// ADR 0007: every file under public/ must be inside the edge binary.
fn check_embedded_assets(bin: &Path) -> R<usize> {
    let data = std::fs::read(bin).ctx("ikili")?;
    let public = root().join("public");
    let mut n = 0;
    for f in list_files(&public) {
        let bytes = std::fs::read(public.join(&f)).ctx("varlık")?;
        let probe_len = bytes.len().min(256);
        if probe_len == 0 {
            continue;
        }
        let head = &bytes[..probe_len];
        let tail = &bytes[bytes.len() - probe_len..];
        let found = |needle: &[u8]| data.windows(needle.len()).any(|w| w == needle);
        if !found(head) || !found(tail) {
            return fail(
                1,
                format!("panel varlığı ikilide yok: public/{} (ADR 0007)", f.display()),
            );
        }
        n += 1;
    }
    Ok(n)
}

// ---------------------------------------------------------------- archives

fn tar_gz(parent: &Path, name: &str, out: &Path) -> R<()> {
    let _ = std::fs::remove_file(out);
    let mut c = Command::new("tar");
    c.env("COPYFILE_DISABLE", "1").arg("-C").arg(parent);
    if cfg!(target_os = "macos") {
        c.args(["--no-mac-metadata", "--no-xattrs"]);
    }
    c.args(["--uid", "0", "--gid", "0", "--uname", "root", "--gname", "root", "-czf"])
        .arg(out)
        .arg(name);
    run(c)
}

fn zip_dir(parent: &Path, name: &str, out: &Path) -> R<()> {
    let _ = std::fs::remove_file(out);
    let mut c = Command::new("ditto");
    c.args(["-c", "-k", "--keepParent", "--norsrc", "--noextattr"])
        .arg(parent.join(name))
        .arg(out);
    run(c)
}

fn ar_member(out: &mut Vec<u8>, name: &str, data: &[u8], mtime: u64) {
    out.extend_from_slice(
        format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            name,
            mtime,
            0,
            0,
            "100644",
            data.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
}

pub fn read_ar(d: &[u8]) -> R<Vec<(String, Vec<u8>)>> {
    if !d.starts_with(b"!<arch>\n") {
        return fail(1, "ar imzası yok");
    }
    let mut i = 8;
    let mut out = vec![];
    while i + 60 <= d.len() {
        let h = &d[i..i + 60];
        if &h[58..60] != b"`\n" {
            return fail(1, format!("ar başlığı bozuk @{i}"));
        }
        let name = String::from_utf8_lossy(&h[0..16])
            .trim()
            .trim_end_matches('/')
            .to_owned();
        let size: usize = String::from_utf8_lossy(&h[48..58]).trim().parse().ctx("ar boyut")?;
        out.push((name, d[i + 60..i + 60 + size].to_vec()));
        i += 60 + size + size % 2;
    }
    Ok(out)
}

/// Debian binary package from a root tree (`./usr/...`) and a control text; verified by reading
/// it back (member order, `2.0\n`, control fields, root:root ownership in both tarballs).
fn build_deb(tree: &Path, control: &str, out: &Path) -> R<()> {
    let work = tree.parent().unwrap().join("deb-work");
    fresh(&work)?;
    let ctl = work.join("control");
    std::fs::create_dir_all(&ctl).ctx("mkdir")?;
    write(&ctl.join("control"), control)?;
    let mut sums = String::new();
    for f in list_files(tree) {
        let md5 = output({
            let mut c = Command::new("md5");
            c.arg("-q").arg(tree.join(&f));
            c
        })?;
        sums.push_str(&format!("{}  {}\n", md5.trim(), f.display()));
    }
    write(&ctl.join("md5sums"), sums)?;
    let tarball = |dir: &Path, out: &Path| -> R<()> {
        let mut c = Command::new("tar");
        c.env("COPYFILE_DISABLE", "1").arg("-C").arg(dir);
        if cfg!(target_os = "macos") {
            c.args(["--no-mac-metadata", "--no-xattrs"]);
        }
        c.args(["--uid", "0", "--gid", "0", "--uname", "root", "--gname", "root", "-czf"])
            .arg(out)
            .arg(".");
        run(c)
    };
    tarball(&ctl, &work.join("control.tar.gz"))?;
    tarball(tree, &work.join("data.tar.gz"))?;
    let mtime = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut ar = b"!<arch>\n".to_vec();
    ar_member(&mut ar, "debian-binary", b"2.0\n", mtime);
    ar_member(
        &mut ar,
        "control.tar.gz",
        &std::fs::read(work.join("control.tar.gz")).ctx("control.tar.gz")?,
        mtime,
    );
    ar_member(
        &mut ar,
        "data.tar.gz",
        &std::fs::read(work.join("data.tar.gz")).ctx("data.tar.gz")?,
        mtime,
    );
    write(out, &ar)?;
    std::fs::remove_dir_all(&work).ok();

    let members = read_ar(&std::fs::read(out).ctx("deb")?)?;
    let names: Vec<&str> = members.iter().map(|(n, _)| n.as_str()).collect();
    if names != ["debian-binary", "control.tar.gz", "data.tar.gz"] || members[0].1 != b"2.0\n" {
        return fail(1, format!(".deb yapısı hatalı: {names:?}"));
    }
    let check = stage().join("deb-check");
    extract(out, &check)?;
    let ctl_text = std::fs::read_to_string(check.join("control/control")).ctx("control")?;
    for field in [
        "Package:",
        "Version:",
        "Architecture:",
        "Maintainer:",
        "Description:",
        "Depends:",
        "Installed-Size:",
    ] {
        if !ctl_text.contains(field) {
            return fail(1, format!(".deb control alanı yok: {field}"));
        }
    }
    for t in ["control.tar.gz", "data.tar.gz"] {
        let listing = output({
            let mut c = Command::new("tar");
            c.arg("-tvzf").arg("-");
            c.stdin(std::process::Stdio::from(
                std::fs::File::open({
                    let p = stage().join(format!("chk-{t}"));
                    std::fs::write(&p, &members.iter().find(|(n, _)| n == t).unwrap().1).ctx("tmp")?;
                    p
                })
                .ctx("tmp")?,
            ));
            c
        })?;
        if listing
            .lines()
            .any(|l| !l.contains("root/root") && !l.split_whitespace().skip(2).take(2).eq(["root", "root"]))
        {
            return fail(1, format!("{t}: root:root olmayan girdi var"));
        }
        let _ = std::fs::remove_file(stage().join(format!("chk-{t}")));
    }
    std::fs::remove_dir_all(&check).ok();
    println!(".deb doğrulandı: ar üyeleri {names:?}, debian-binary 2.0, control alanları tam, tüm girdiler root:root");
    Ok(())
}

// ---------------------------------------------------------------- dist bookkeeping

fn meta(file: &str, v: Value) -> R<()> {
    write(
        &dist().join(".meta").join(format!("{file}.json")),
        serde_json::to_string_pretty(&v).unwrap(),
    )
}

/// Regenerate dist/SHA256SUMS and dist/MANIFEST.json from everything in dist/ (idempotent; a
/// re-run of only one package command keeps the others listed).
pub fn finalize_dist() -> R<()> {
    let d = dist();
    let tree = tree_digest()?;
    let mut files: Vec<PathBuf> = list_files(&d)
        .into_iter()
        .filter(|f| {
            let s = f.to_string_lossy();
            !s.starts_with(".stage")
                && !s.starts_with(".meta")
                && s != "SHA256SUMS"
                && s != "MANIFEST.json"
                && !s.ends_with(".DS_Store")
        })
        .collect();
    files.sort();
    let mut sums = String::new();
    let mut entries = vec![];
    for f in &files {
        let p = d.join(f);
        let sha = sha256_file(&p)?;
        let rel = f.to_string_lossy().to_string();
        sums.push_str(&format!("{sha}  {rel}\n"));
        if rel.starts_with("LICENSES/") {
            continue;
        }
        let mut e = json!({"file": rel, "size": std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0), "sha256": sha});
        if let Some(m) = read_json(
            &d.join(".meta")
                .join(format!("{}.json", f.file_name().unwrap().to_string_lossy())),
        ) {
            for (k, v) in m.as_object().unwrap() {
                e[k] = v.clone();
            }
        }
        entries.push(e);
    }
    write(&d.join("SHA256SUMS"), &sums)?;
    let manifest = json!({
        "product": "GUIDE", "version": version(), "generatedAt": now_rfc3339(),
        "sourceTree": {"algorithm": "sha256 over sorted path+sha256 of src, crates, tests, database, resources, public, Cargo.*, build.rs (tests/system tree_digest)", "valueNow": tree.0, "files": tree.1,
            "note": "Her paket girdisinin treeDigestAtBuild alanı derleme anındaki özettir; valueNow'dan farklıysa paket eski kaynaktan derlenmiştir."},
        "licenses": "LICENSES/<paket>/THIRD-PARTY.md", "sbom": "SBOM/<paket>.cdx.json (CycloneDX 1.5)",
        "artifacts": entries,
    });
    write(
        &d.join("MANIFEST.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )?;
    let mut c = Command::new("shasum");
    c.current_dir(&d).args(["-a", "256", "-c", "--quiet", "SHA256SUMS"]);
    run(c)?;
    println!(
        "dist/SHA256SUMS ({} dosya, shasum -c geçti) ve dist/MANIFEST.json güncellendi",
        files.len()
    );
    Ok(())
}

fn ensure_gitignore() -> R<()> {
    let p = root().join(".gitignore");
    let text = std::fs::read_to_string(&p).unwrap_or_default();
    let mut add = String::new();
    for l in ["/dist", "/.guide-dev"] {
        if !text.lines().any(|x| x == l) {
            add.push_str(l);
            add.push('\n');
        }
    }
    if !add.is_empty() {
        write(
            &p,
            format!("{text}{}{add}", if text.ends_with('\n') { "" } else { "\n" }),
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------- package:edge

pub fn package_edge() -> R<()> {
    need_tool("cargo-zigbuild", "cargo install cargo-zigbuild")?;
    need_tool("zig", "brew install zig")?;
    ensure_gitignore()?;
    let v = version();
    let tree = tree_digest()?;
    for (spec, triple, arch) in EDGE_TARGETS {
        let bin = build_bin("guide", "guide-edge", Some(spec), Some(triple), true)?;
        let name = format!("guide-edge_{v}_{arch}");
        let parent = stage().join("edge");
        let s = parent.join(&name);
        fresh(&s)?;
        copy_exec(&bin, &s.join("bin/guide-edge"))?;
        let assets = check_embedded_assets(&bin)?;
        for f in list_files(&root().join("ops")) {
            let dst = s.join("ops").join(&f);
            std::fs::create_dir_all(dst.parent().unwrap()).ctx("mkdir")?;
            std::fs::copy(root().join("ops").join(&f), &dst).ctx("ops")?;
        }
        for doc in [
            "install.md",
            "operations.md",
            "backup-restore.md",
            "two-node.md",
            "rollback.md",
            "hardware.md",
        ] {
            let p = root().join("docs/ops").join(doc);
            if p.exists() {
                std::fs::create_dir_all(s.join("docs/ops")).ctx("mkdir")?;
                std::fs::copy(&p, s.join("docs/ops").join(doc)).ctx(doc)?;
            }
        }
        let glibc = max_glibc(&bin).unwrap_or_default();
        let ver = json!({"product": "guide-edge", "version": v, "arch": arch, "target": spec, "minGlibc": glibc,
            "needed": elf_needed(&bin), "builtAt": now_rfc3339(), "treeDigest": tree.0, "embeddedPanelAssets": assets,
            "os": if arch == "arm64" { "Raspberry Pi OS 64-bit (bookworm, glibc 2.36) / Debian 12 arm64" } else { "Debian 12 / Ubuntu 22.04+ x86_64 (laboratuvar sunucusu)" },
            "signing": "imzasız (SHA256SUMS ile bütünlük; yayın imzası yok)"});
        write(&s.join("VERSION.json"), serde_json::to_string_pretty(&ver).unwrap())?;
        write(
            &s.join("README.txt"),
            format!(
                "GUIDE edge {v} ({arch}, {spec})\n\nKurulum (internet gerekmez): sudo ./ops/install.sh — ayrıntı docs/ops/install.md\nDoğrulama: sha256sum -c SHA256SUMS\nPanel varlıkları ikiliye gömülüdür (ADR 0007); göçler ikilide.\nBu paket CA özel anahtarı, test anahtarı, .env, profil, veritabanı, log veya PDF İÇERMEZ.\n"
            ),
        )?;
        let (n, missing) = licences_and_sbom(
            triple,
            &["guide"],
            &format!("guide-edge-{arch}"),
            &s.join("LICENSES"),
            &s.join("SBOM/guide-edge.cdx.json"),
        )?;
        let mut sums = String::new();
        for f in list_files(&s) {
            sums.push_str(&format!("{}  {}\n", sha256_file(&s.join(&f))?, f.display()));
        }
        write(&s.join("SHA256SUMS"), sums)?;
        let v_ = audit_dir(&s);
        if !v_.is_empty() {
            return fail(1, format!("paket içerik denetimi başarısız:\n  {}", v_.join("\n  ")));
        }
        let out = dist().join(format!("{name}.tar.gz"));
        tar_gz(&parent, &name, &out)?;
        audit_archive(&out)?;
        copy_dir(&s.join("LICENSES"), &dist().join("LICENSES").join(&name))?;
        std::fs::copy(
            s.join("SBOM/guide-edge.cdx.json"),
            dist().join("SBOM").join(format!("{name}.cdx.json")),
        )
        .or_else(|_| {
            std::fs::create_dir_all(dist().join("SBOM")).and_then(|_| {
                std::fs::copy(
                    s.join("SBOM/guide-edge.cdx.json"),
                    dist().join("SBOM").join(format!("{name}.cdx.json")),
                )
            })
        })
        .ctx("sbom")?;
        meta(
            &format!("{name}.tar.gz"),
            json!({"platform": "linux (Raspberry Pi OS / Debian)", "arch": arch, "target": spec, "minGlibc": glibc,
            "signing": "imzasız (SHA256SUMS)", "builtAt": now_rfc3339(), "treeDigestAtBuild": tree.0, "crates": n, "licenseTextMissing": missing, "embeddedPanelAssets": assets,
            "binarySha256": sha256_file(&bin)?}),
        )?;
        println!("{}  {}", out.display(), human(std::fs::metadata(&out).unwrap().len()));
        std::fs::remove_dir_all(&s).ok();
    }
    finalize_dist()
}

// ---------------------------------------------------------------- package:desktop

pub fn package_desktop(args: &[String]) -> R<()> {
    ensure_gitignore()?;
    let only = match args {
        [] => None,
        [f, v] if f == "--only" && ["macos", "linux", "windows"].contains(&v.as_str()) => Some(v.as_str()),
        _ => return fail(2, "kullanım: cargo xtask package:desktop [--only macos|linux|windows]"),
    };
    let want = |p: &str| only.is_none_or(|o| o == p);
    let mut done = vec![];
    let mut not_run = vec![];
    if !want("macos") {
    } else if cfg!(target_os = "macos") {
        macos()?;
        done.push("macOS arm64 zip/dmg");
    } else {
        not_run.push("macOS: yalnız macOS üzerinde paketlenir");
    }
    match if want("linux") {
        linux_desktop()
    } else {
        Err(Fail {
            code: 0,
            msg: String::new(),
        })
    } {
        Ok(()) => done.push("Linux x86_64 tar.gz + deb"),
        Err(f) if f.code == 0 => {}
        Err(f) if f.code == 4 => not_run.push("Linux: cargo-zigbuild/zig yok"),
        Err(f) => return Err(f),
    }
    match if want("windows") {
        windows()
    } else {
        Err(Fail {
            code: 0,
            msg: String::new(),
        })
    } {
        Err(f) if f.code == 0 => {}
        Ok(()) => done.push("Windows x86_64 zip + MSI (wixl varsa; kurulum ÇALIŞTIRILAMADI)"),
        Err(f) if f.code == 4 => {
            eprintln!("{}", f.msg);
            not_run.push("Windows: mingw-w64 yok")
        }
        Err(f) => return Err(f),
    }
    finalize_dist()?;
    println!("tamam: {}", done.join(", "));
    for n in not_run {
        println!("ÇALIŞTIRILAMADI: {n}");
    }
    Ok(())
}

const TEST_NOTE: &str = "TEST PAKETİ — imzasız/notarize edilmemiş. Kurumsal imza yetkisi olmadan üretildi.\n\
Güvenlik ayarlarını (Gatekeeper, SmartScreen) KAPATMAYIN; yalnız bu dosya için tek seferlik izin verin\n\
ve SHA256SUMS ile özeti doğrulayın. Kurulum: KURULUM.md (docs/ops/desktop-install.md)\n";

fn macos() -> R<()> {
    let v = version();
    let tree = tree_digest()?;
    let desk = build_bin("guide-desktop", "guide-desktop", None, None, false)?;
    let cli = build_bin("guide-client", "guide", None, None, false)?;
    let name = format!("GUIDE_{v}_macos_arm64");
    let parent = stage().join("macos");
    let s = parent.join(&name);
    fresh(&s)?;
    let mut c = Command::new("bash");
    c.arg(root().join("crates/guide-desktop/packaging/macos/bundle.sh"))
        .arg(&s)
        .env("GUIDE_DESKTOP_BIN", &desk)
        .env("GUIDE_VERSION", &v)
        .env_remove("GUIDE_SIGN_IDENTITY");
    run(c)?;
    copy_exec(&cli, &s.join("guide"))?;
    std::fs::copy(root().join("docs/ops/desktop-install.md"), s.join("KURULUM.md")).ctx("desktop-install.md")?;
    let mut sign = Command::new("codesign");
    sign.args(["--force", "--sign", "-"]).arg(s.join("guide"));
    run(sign)?;
    let minos = macos_minos(&desk).unwrap_or_default();
    write(
        &s.join("README-TEST-PAKETI.txt"),
        format!(
            "GUIDE {v} — macOS arm64 (en düşük macOS {minos})\n\n{TEST_NOTE}\nİçerik: GUIDE.app (masaüstü), guide (komut satırı istemcisi; ör. /usr/local/bin altına kopyalayın).\n"
        ),
    )?;
    let (n, missing) = licences_and_sbom(
        "aarch64-apple-darwin",
        &["guide-desktop", "guide-client"],
        "guide-desktop-macos-arm64",
        &s.join("LICENSES"),
        &s.join("SBOM/guide-desktop.cdx.json"),
    )?;
    let out = dist().join(format!("{name}.zip"));
    zip_dir(&parent, &name, &out)?;
    audit_archive(&out)?;
    // The zip must keep the signature valid after extraction.
    let chk = stage().join("zip-check");
    extract(&out, &chk)?;
    let mut verify = Command::new("codesign");
    verify
        .args(["--verify", "--deep", "--strict"])
        .arg(chk.join(&name).join("GUIDE.app"));
    run(verify)?;
    std::fs::remove_dir_all(&chk).ok();
    let common = json!({"platform": "macOS", "arch": "arm64", "target": "aarch64-apple-darwin", "minOs": format!("macOS {minos} (LC_BUILD_VERSION minos)"),
        "signing": "ad-hoc (codesign -s -), notarize edilmemiş — TEST PAKETİ", "builtAt": now_rfc3339(), "treeDigestAtBuild": tree.0, "crates": n, "licenseTextMissing": missing});
    meta(&format!("{name}.zip"), common.clone())?;
    let dmg = dist().join(format!("{name}.dmg"));
    let _ = std::fs::remove_file(&dmg);
    if which("hdiutil").is_some() {
        let mut h = Command::new("hdiutil");
        h.args([
            "create",
            "-quiet",
            "-fs",
            "HFS+",
            "-format",
            "UDZO",
            "-volname",
            &format!("GUIDE {v} TEST"),
            "-srcfolder",
        ])
        .arg(&s)
        .arg(&dmg);
        match run(h) {
            Ok(()) => meta(&format!("{name}.dmg"), common.clone())?,
            Err(f) => eprintln!("UYARI: .dmg üretilemedi ({}); zip geçerli", f.msg),
        }
    }
    copy_dir(&s.join("LICENSES"), &dist().join("LICENSES").join(&name))?;
    std::fs::create_dir_all(dist().join("SBOM")).ctx("mkdir")?;
    std::fs::copy(
        s.join("SBOM/guide-desktop.cdx.json"),
        dist().join("SBOM").join(format!("{name}.cdx.json")),
    )
    .ctx("sbom")?;
    std::fs::remove_dir_all(&s).ok();
    println!("{}  {}", out.display(), human(std::fs::metadata(&out).unwrap().len()));
    Ok(())
}

fn linux_desktop() -> R<()> {
    need_tool("cargo-zigbuild", "cargo install cargo-zigbuild")?;
    need_tool("zig", "brew install zig")?;
    let v = version();
    let tree = tree_digest()?;
    let (spec, triple) = LINUX_DESKTOP;
    let desk = build_bin("guide-desktop", "guide-desktop", Some(spec), Some(triple), true)?;
    let cli = build_bin("guide-client", "guide", Some(spec), Some(triple), true)?;
    let glibc = [max_glibc(&desk), max_glibc(&cli)]
        .into_iter()
        .flatten()
        .max_by_key(|g| g.split('.').nth(1).and_then(|m| m.parse::<u32>().ok()).unwrap_or(0))
        .unwrap_or_default();
    let mut needed: BTreeSet<String> = elf_needed(&desk).into_iter().collect();
    needed.extend(elf_needed(&cli));
    let name = format!("GUIDE_{v}_linux_x86_64");
    let parent = stage().join("linux");
    let s = parent.join(&name);
    fresh(&s)?;
    copy_exec(&desk, &s.join("guide-desktop"))?;
    copy_exec(&cli, &s.join("guide"))?;
    let pk = root().join("crates/guide-desktop/packaging");
    std::fs::copy(pk.join("linux/guide-desktop.desktop"), s.join("guide-desktop.desktop")).ctx("desktop")?;
    std::fs::copy(pk.join("macos/icon.svg"), s.join("guide-desktop.svg")).ctx("icon")?;
    std::fs::copy(root().join("docs/ops/desktop-install.md"), s.join("KURULUM.md")).ctx("desktop-install.md")?;
    write(
        &s.join("README-TEST-PAKETI.txt"),
        format!(
            "GUIDE {v} — Linux x86_64 (glibc ≥ {glibc})\n\n{TEST_NOTE}\nGereken: Secret Service (GNOME Keyring veya KWallet), X11 veya Wayland, OpenGL/EGL.\nDoğrudan ELF bağımlılıkları: {}\n",
            needed.iter().cloned().collect::<Vec<_>>().join(", ")
        ),
    )?;
    let (n, missing) = licences_and_sbom(
        triple,
        &["guide-desktop", "guide-client"],
        "guide-desktop-linux-x86_64",
        &s.join("LICENSES"),
        &s.join("SBOM/guide-desktop.cdx.json"),
    )?;
    let out = dist().join(format!("{name}.tar.gz"));
    tar_gz(&parent, &name, &out)?;
    audit_archive(&out)?;
    let common = json!({"platform": "Linux (Debian 12 / Ubuntu 22.04+)", "arch": "x86_64", "target": spec, "minGlibc": glibc, "needed": needed,
        "signing": "imzasız — TEST PAKETİ", "builtAt": now_rfc3339(), "treeDigestAtBuild": tree.0, "crates": n, "licenseTextMissing": missing});
    meta(&format!("{name}.tar.gz"), common.clone())?;

    // .deb
    let tree_dir = parent.join("deb-root");
    fresh(&tree_dir)?;
    copy_exec(&desk, &tree_dir.join("usr/bin/guide-desktop"))?;
    copy_exec(&cli, &tree_dir.join("usr/bin/guide"))?;
    write(
        &tree_dir.join("usr/share/applications/guide-desktop.desktop"),
        std::fs::read(pk.join("linux/guide-desktop.desktop")).ctx("desktop")?,
    )?;
    write(
        &tree_dir.join("usr/share/icons/hicolor/scalable/apps/guide-desktop.svg"),
        std::fs::read(pk.join("macos/icon.svg")).ctx("icon")?,
    )?;
    write(
        &tree_dir.join("usr/share/doc/guide-desktop/README-TEST-PAKETI.txt"),
        std::fs::read(s.join("README-TEST-PAKETI.txt")).ctx("readme")?,
    )?;
    write(
        &tree_dir.join("usr/share/doc/guide-desktop/THIRD-PARTY.md"),
        std::fs::read(s.join("LICENSES/THIRD-PARTY.md")).ctx("tp")?,
    )?;
    let size_kb: u64 = list_files(&tree_dir)
        .iter()
        .map(|f| std::fs::metadata(tree_dir.join(f)).map(|m| m.len()).unwrap_or(0))
        .sum::<u64>()
        / 1024
        + 1;
    let mut depends = vec![format!("libc6 (>= {glibc})")];
    if needed.iter().any(|n| n.starts_with("libgcc_s")) {
        depends.push("libgcc-s1".into());
    }
    let control = std::fs::read_to_string(pk.join("linux/debian-control"))
        .ctx("debian-control")?
        .replace("__VERSION__", &v)
        .replace("__INSTALLED_SIZE__", &size_kb.to_string())
        .replace("__DEPENDS__", &depends.join(", "));
    let deb = dist().join(format!("guide-desktop_{v}_amd64.deb"));
    build_deb(&tree_dir, &control, &deb)?;
    audit_archive(&deb)?;
    let mut m = common.clone();
    m["debDepends"] = json!(depends);
    m["builtWith"] = json!("xtask ar+tar (dpkg-deb yok); yapı geri okunarak doğrulandı");
    meta(&format!("guide-desktop_{v}_amd64.deb"), m)?;
    copy_dir(&s.join("LICENSES"), &dist().join("LICENSES").join(&name))?;
    std::fs::create_dir_all(dist().join("SBOM")).ctx("mkdir")?;
    std::fs::copy(
        s.join("SBOM/guide-desktop.cdx.json"),
        dist().join("SBOM").join(format!("{name}.cdx.json")),
    )
    .ctx("sbom")?;
    std::fs::remove_dir_all(&s).ok();
    std::fs::remove_dir_all(&tree_dir).ok();
    println!("{}  {}", out.display(), human(std::fs::metadata(&out).unwrap().len()));
    println!("{}  {}", deb.display(), human(std::fs::metadata(&deb).unwrap().len()));
    Ok(())
}

fn windows() -> R<()> {
    need_tool("x86_64-w64-mingw32-gcc", "brew install mingw-w64")?;
    let v = version();
    let tree = tree_digest()?;
    let desk = build_bin("guide-desktop", "guide-desktop", Some(WINDOWS), Some(WINDOWS), false)?;
    let cli = build_bin("guide-client", "guide", Some(WINDOWS), Some(WINDOWS), false)?;
    let name = format!("GUIDE_{v}_windows_x86_64");
    let parent = stage().join("windows");
    let s = parent.join(&name);
    fresh(&s)?;
    std::fs::copy(&desk, s.join("guide-desktop.exe")).ctx("exe")?;
    std::fs::copy(&cli, s.join("guide.exe")).ctx("exe")?;
    std::fs::copy(root().join("docs/ops/desktop-install.md"), s.join("KURULUM.md")).ctx("desktop-install.md")?;
    std::fs::create_dir_all(s.join("packaging")).ctx("mkdir")?;
    std::fs::copy(
        root().join("crates/guide-desktop/packaging/windows/guide-desktop.wxs"),
        s.join("packaging/guide-desktop.wxs"),
    )
    .ctx("wxs")?;
    std::fs::copy(
        root().join("crates/guide-desktop/packaging/windows/guide-desktop.wixl.wxs"),
        s.join("packaging/guide-desktop.wixl.wxs"),
    )
    .ctx("wixl wxs")?;
    let (os, sub) = pe_versions(&desk).unwrap_or_default();
    write(
        &s.join("README-TEST-PAKETI.txt"),
        format!(
            "GUIDE {v} — Windows x86_64 (PE başlığı: işletim sistemi {os}, alt sistem {sub}; Rust x86_64-pc-windows-gnu hedefi Windows 10+ destekler)\r\n\r\n{}\r\nMSI: ayrı dosya {name}.msi (wixl/msitools ile üretildiyse; imzasız, kurulumu Windows'ta denenmedi). Kaynak: packaging/guide-desktop.wixl.wxs (wixl), packaging/guide-desktop.wxs (WiX v4).\r\nWindows'ta WiX v4 ile: wix build packaging\\guide-desktop.wxs -d BinDir=. -d Version={v} -o GUIDE.msi\r\n",
            TEST_NOTE.replace('\n', "\r\n")
        ),
    )?;
    let (n, missing) = licences_and_sbom(
        WINDOWS,
        &["guide-desktop", "guide-client"],
        "guide-desktop-windows-x86_64",
        &s.join("LICENSES"),
        &s.join("SBOM/guide-desktop.cdx.json"),
    )?;
    let out = dist().join(format!("{name}.zip"));
    zip_dir(&parent, &name, &out)?;
    audit_archive(&out)?;
    let msi_state = msi(&s, &name, &v, &os, &sub, &tree.0)?;
    meta(
        &format!("{name}.zip"),
        json!({"platform": "Windows", "arch": "x86_64", "target": WINDOWS, "minOs": format!("Windows 10+ (PE OS {os}, alt sistem {sub})"),
        "signing": "imzasız (Authenticode yok) — TEST PAKETİ; SmartScreen uyarısı beklenir", "msi": msi_state,
        "builtAt": now_rfc3339(), "treeDigestAtBuild": tree.0, "crates": n, "licenseTextMissing": missing}),
    )?;
    copy_dir(&s.join("LICENSES"), &dist().join("LICENSES").join(&name))?;
    std::fs::create_dir_all(dist().join("SBOM")).ctx("mkdir")?;
    std::fs::copy(
        s.join("SBOM/guide-desktop.cdx.json"),
        dist().join("SBOM").join(format!("{name}.cdx.json")),
    )
    .ctx("sbom")?;
    std::fs::remove_dir_all(&s).ok();
    println!("{}  {}", out.display(), human(std::fs::metadata(&out).unwrap().len()));
    Ok(())
}

/// Unsigned test MSI with wixl (msitools) from the staged tree; returns the metadata note.
/// No wixl → explicit warning and no file (never a placeholder MSI).
fn msi(stage_dir: &Path, name: &str, v: &str, os: &str, sub: &str, tree: &str) -> R<String> {
    let out = dist().join(format!("{name}.msi"));
    let _ = std::fs::remove_file(&out);
    let Some(wixl) = which("wixl") else {
        eprintln!("UYARI: wixl yok (brew install msitools) — MSI ÜRETİLMEDİ; yalnız zip + wxs.");
        return Ok("ÇALIŞTIRILAMADI: wixl yok (wxs pakette)".into());
    };
    // wixl converts paths to the MSI codepage and fails on non-ASCII parents (e.g. "Buğra"):
    // run inside the staged tree with relative paths only.
    let tmp = "GUIDE-test.msi";
    let mut c = Command::new(wixl);
    c.current_dir(stage_dir)
        .args(["-a", "x64", "-D", "BinDir=.", "-D"])
        .arg(format!("Version={v}"))
        .args(["-o", tmp, "packaging/guide-desktop.wixl.wxs"]);
    run(c)?;
    std::fs::rename(stage_dir.join(tmp), &out).ctx("msi taşı")?;
    let files = match which("msiinfo") {
        Some(mi) => {
            let o = Command::new(mi)
                .args(["export"])
                .arg(&out)
                .arg("File")
                .output()
                .ctx("msiinfo")?;
            let txt = String::from_utf8_lossy(&o.stdout).into_owned();
            for want in ["guide-desktop.exe", "guide.exe", "README-TEST-PAKETI.txt"] {
                if !txt.contains(want) {
                    return fail(1, format!("MSI File tablosunda {want} yok"));
                }
            }
            txt.lines().skip(3).count()
        }
        None => 0,
    };
    meta(
        &format!("{name}.msi"),
        json!({"platform": "Windows", "arch": "x86_64", "target": WINDOWS, "minOs": format!("Windows 10+ (PE OS {os}, alt sistem {sub})"),
        "format": "MSI (wixl/msitools, WiX v3 alt kümesi: guide-desktop.wixl.wxs)", "fileTableRows": files,
        "signing": "imzasız (Authenticode yok) — TEST PAKETİ", "install": "ÇALIŞTIRILAMADI: Windows'ta kurulum denenmedi",
        "builtAt": now_rfc3339(), "treeDigestAtBuild": tree}),
    )?;
    println!(
        "{}  {}",
        out.display(),
        human(std::fs::metadata(&out).ctx("msi")?.len())
    );
    Ok(format!("{name}.msi (wixl, imzasız; kurulum ÇALIŞTIRILAMADI)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_key() -> String {
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n{}\n-----END PRIVATE KEY-----\n",
            random_b64(48),
            random_b64(48)
        )
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xtask-audit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn audit_rejects_planted_ca_key_db_env_and_profile() {
        let d = tmp("bad");
        std::fs::write(d.join("ca.key"), fake_key()).unwrap();
        std::fs::write(d.join("notes.txt"), fake_key()).unwrap();
        std::fs::write(d.join("guide.sqlite"), b"SQLite format 3\0").unwrap();
        std::fs::write(d.join(".env"), b"APP_KEY=x").unwrap();
        std::fs::create_dir_all(d.join("profiles/alice")).unwrap();
        std::fs::write(d.join("profiles/alice/profile.json"), b"{}").unwrap();
        let v = audit_dir(&d);
        for want in ["ca.key", "notes.txt: PEM", "guide.sqlite", ".env", "profiles/alice"] {
            assert!(v.iter().any(|x| x.contains(want)), "{want} yakalanmadı: {v:?}");
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn audit_accepts_clean_tree_and_bare_pem_label() {
        let d = tmp("ok");
        std::fs::write(
            d.join("guide-edge"),
            b"\x7fELF...-----BEGIN PRIVATE KEY-----\0-----END PRIVATE KEY-----\0",
        )
        .unwrap();
        std::fs::create_dir_all(d.join("ops")).unwrap();
        std::fs::write(d.join("ops/guide.env.example"), b"APP_KEY=\n").unwrap();
        std::fs::write(
            d.join("ca.crt"),
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(audit_dir(&d).is_empty(), "{:?}", audit_dir(&d));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn ar_roundtrip() {
        let mut a = b"!<arch>\n".to_vec();
        ar_member(&mut a, "debian-binary", b"2.0\n", 1);
        ar_member(&mut a, "x", b"abc", 1);
        let m = read_ar(&a).ok().unwrap();
        assert_eq!(m[0], ("debian-binary".into(), b"2.0\n".to_vec()));
        assert_eq!(m[1].1, b"abc");
    }
}
