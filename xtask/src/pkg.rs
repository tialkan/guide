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
    let mut c = dist_cargo(
        if zig { "zigbuild" } else { "build" },
        triple.unwrap_or(host_triple()),
        &[],
    )?;
    c.args(["--release", "-p", pkg, "--bin", bin]);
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
    if let Some(path) = builder_path(&std::fs::read(&p).ctx("ikili")?) {
        return fail(1, format!("{bin}: ikilide derleme makinesinin yolu var: {path}"));
    }
    Ok(p)
}

/// Compilers besides rustc: name in the record, program, version argument.
const ZIG: (&str, &str, &str) = ("zig", "zig", "version");
const MINGW: (&str, &str, &str) = ("mingw", "x86_64-w64-mingw32-gcc", "-dumpfullversion");

/// What a package was built from and with; written to VERSION.json and MANIFEST.json.
fn provenance(commit: &str, tools: &[(&str, &str, &str)]) -> Value {
    let mut used = json!({"rustc": probe("rustc", &["-V"])});
    for (name, program, arg) in tools {
        used[*name] = json!(probe(program, &[*arg]));
    }
    json!({"commit": commit, "tools": used})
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

/// Windows opens a console window next to a program linked with subsystem 3; 2 is a window program.
fn pe_subsystem(d: &[u8]) -> Option<u16> {
    let pe = u32::from_le_bytes(d.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if d.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let at = pe + 4 + 20 + 68;
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

/// `android:debuggable` in a compiled (binary) AndroidManifest.xml; `None` if it cannot be read.
fn apk_debuggable(d: &[u8]) -> Option<bool> {
    const DEBUGGABLE: u32 = 0x0101_000f;
    let u16at = |o: usize| Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?) as usize);
    let u32at = |o: usize| Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?));
    if u16at(0)? != 0x0003 {
        return None;
    }
    let (mut at, mut ids, mut elements) = (u16at(2)?, vec![], 0);
    while at < d.len() {
        let (kind, header, size) = (u16at(at)?, u16at(at + 2)?, u32at(at + 4)? as usize);
        if size < 8 {
            return None;
        }
        match kind {
            // Resource map: attribute name index → Android resource id.
            0x0180 => {
                for o in (at + header..at + size).step_by(4) {
                    ids.push(u32at(o)?);
                }
            }
            // Start element: attributes of (ns, name, raw, type, value).
            0x0102 => {
                elements += 1;
                let body = at + header;
                let (first, step, count) = (body + u16at(body + 8)?, u16at(body + 10)?, u16at(body + 12)?);
                for i in 0..count {
                    let a = first + i * step;
                    if ids.get(u32at(a + 4)? as usize) == Some(&DEBUGGABLE) && u32at(a + 16)? != 0 {
                        return Some(true);
                    }
                }
            }
            _ => {}
        }
        at += size;
    }
    (elements > 0).then_some(false)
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
    let mut c = cargo("metadata");
    c.args(["--format-version", "1", "--filter-platform", triple]);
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

/// Cargo still accepts the old `MIT/Apache-2.0` form; SPDX (and CycloneDX `expression`) does not.
fn spdx(license: &str) -> String {
    license.split('/').map(str::trim).collect::<Vec<_>>().join(" OR ")
}

/// First lines of the official EUPL text; the content audit looks for it in every package.
const EUPL_MARK: &str = "EUROPEAN UNION PUBLIC LICENCE";
pub const COMBINED: &str = "LICENSES.txt";

/// LICENSES/THIRD-PARTY.md + licence texts, all of them again in the single LICENSES/LICENSES.txt
/// (.deb, MSI and APK carry only that file), and a CycloneDX 1.5 JSON SBOM. `extra` lists
/// components that are not crates.
pub fn licences_and_sbom(
    triple: &str,
    roots: &[&str],
    component: &str,
    extra: &str,
    lic_dir: &Path,
    sbom: &Path,
) -> R<(usize, usize)> {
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
    // Text → crates carrying it: hundreds of crates ship the same Apache-2.0 file.
    let mut texts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut list = String::new();
    for c in &crates {
        let license = spdx(&c.license);
        list.push_str(&format!("{} {}: {license}\n", c.name, c.version));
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
            // Font crates keep the texts next to the fonts (epaint_default_fonts: OFL, UFL, MIT).
            if files.is_empty() {
                files.extend(
                    list_files(&c.dir.join("fonts"))
                        .into_iter()
                        .filter(|f| f.extension().is_some_and(|e| e == "txt"))
                        .map(|f| Path::new("fonts").join(f).to_string_lossy().into_owned()),
                );
            }
            let sub = lic_dir.join(format!("{}-{}", c.name, c.version));
            for f in &files {
                let dst = sub.join(Path::new(f).file_name().unwrap());
                std::fs::create_dir_all(&sub).ctx("mkdir")?;
                std::fs::copy(c.dir.join(f), dst).ctx(f)?;
                let text = std::fs::read(c.dir.join(f)).ctx(f)?;
                texts
                    .entry(String::from_utf8_lossy(&text).trim().to_owned())
                    .or_default()
                    .push(format!("{} {}", c.name, c.version));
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
        md.push_str(&format!("| {} | {} | {} | {} |\n", c.name, c.version, license, text));
        let purl = format!("pkg:cargo/{}@{}", c.name, c.version);
        let mut comp = json!({"type": "library", "bom-ref": purl, "name": c.name, "version": c.version, "purl": purl,
            "licenses": [{"expression": license}]});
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
    for f in list_files(&root().join("public/assets/fonts")) {
        if f.extension().is_some_and(|e| e == "txt") {
            let text = std::fs::read_to_string(root().join("public/assets/fonts").join(&f)).ctx("yazı tipi lisansı")?;
            texts
                .entry(text.trim().to_owned())
                .or_default()
                .push(format!("yazı tipi {}", f.display()));
        }
    }
    let read = |f: &str| std::fs::read_to_string(root().join(f)).ctx(f);
    let rule = "=".repeat(78);
    let mut all = format!(
        "GUIDE {} lisans bildirimleri: {component} ({triple})\n{TREE_LINE}{tree}\n\n{rule}\n{}\n{rule}\n{}\n{rule}\n\
         Üçüncü taraf bileşenler\nKaynak kodları: https://crates.io/crates/<ad>/<sürüm>\n\n{list}{extra}",
        version(),
        read("NOTICE.md")?.trim(),
        read("LICENSE")?.trim(),
    );
    for (text, users) in &texts {
        all.push_str(&format!("\n{rule}\n{}\n{rule}\n{text}\n", users.join(", ")));
    }
    write(&lic_dir.join(COMBINED), all)?;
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

/// Line of LICENSES.txt that ties an APK (built by Gradle, not here) to the source tree.
const TREE_LINE: &str = "Kaynak ağacı özeti: ";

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

/// What each package kind must hold, next to what [`audit_dir`] says it must not.
/// `debug_apk`: a development APK (CI build artefact), never a release.
fn audit_package(dir: &Path, name: &str, debug_apk: bool) -> Vec<String> {
    let mut v = audit_dir(dir);
    let files = list_files(dir);
    let holds = |f: &Path, marks: &[&str]| {
        std::fs::read_to_string(dir.join(f)).is_ok_and(|t| marks.iter().all(|m| t.contains(m)))
    };
    let single = [".deb", ".msi", ".apk"].iter().any(|e| name.ends_with(e));
    let licensed = if single {
        files
            .iter()
            .any(|f| f.ends_with(COMBINED) && holds(f, &[EUPL_MARK, "Üçüncü taraf bileşenler"]))
    } else {
        files
            .iter()
            .any(|f| f.ends_with("LICENSES/LICENSE") && holds(f, &[EUPL_MARK]))
            && files.iter().any(|f| f.ends_with("LICENSES/THIRD-PARTY.md"))
    };
    if !licensed {
        let want = if single { COMBINED } else { "LICENSES/" };
        v.push(format!(
            "{want} yok ya da EUPL metnini ve üçüncü taraf listesini içermiyor"
        ));
    }
    for f in &files {
        let base = f.file_name().unwrap().to_string_lossy();
        let Ok(data) = std::fs::read(dir.join(f)) else { continue };
        if base == "guide-desktop.exe" && pe_subsystem(&data) != Some(2) {
            v.push(format!(
                "{}: PE alt sistemi {:?}, 2 (pencere) olmalı; konsol penceresi açar",
                f.display(),
                pe_subsystem(&data)
            ));
        }
        // Only our own binaries: prebuilt third-party libraries are not built here.
        let binary = [&b"\x7fELF"[..], b"MZ", b"\xcf\xfa\xed\xfe"]
            .iter()
            .any(|m| data.starts_with(m));
        if binary
            && base.contains("guide")
            && let Some(path) = builder_path(&data)
        {
            v.push(format!("{}: derleme makinesinin yolu: {path}", f.display()));
        }
    }
    if name.ends_with(".apk") && !debug_apk {
        match std::fs::read(dir.join("AndroidManifest.xml"))
            .ok()
            .and_then(|d| apk_debuggable(&d))
        {
            Some(false) => {}
            Some(true) => v.push("AndroidManifest.xml: android:debuggable=true, sürüm olarak dağıtılamaz".into()),
            None => v.push("AndroidManifest.xml okunamadı".into()),
        }
    }
    v
}

/// The v2+ signing block sits between the zip entries and the central directory, uncompressed.
fn apk_signature(apk: &[u8]) -> Result<(), &'static str> {
    let has = |n: &[u8]| apk.windows(n.len()).any(|w| w == n);
    if !has(b"APK Sig Block 42") {
        Err("APK imzasız (v2 imza bloğu yok)")
    } else if has(b"Android Debug") {
        Err("APK hata ayıklama anahtarıyla (Android Debug) imzalı")
    } else {
        Ok(())
    }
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
    } else if name.ends_with(".zip") && cfg!(target_os = "macos") {
        let mut c = Command::new("ditto");
        c.args(["-x", "-k"]).arg(archive).arg(into);
        run(c)
    } else if name.ends_with(".zip") || name.ends_with(".apk") {
        need_tool("unzip", "apt install unzip")?;
        let mut c = Command::new("unzip");
        c.arg("-qo").arg(archive).arg("-d").arg(into);
        run(c)
    } else if name.ends_with(".msi") {
        need_tool("msiextract", "brew install msitools")?;
        let mut c = Command::new("msiextract");
        c.arg("-C").arg(into).arg(archive).stdout(std::process::Stdio::null());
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

/// Extract and audit as a release; Err lists violations.
pub fn audit_archive(archive: &Path) -> R<usize> {
    audit_archive_as(archive, false)
}

fn audit_archive_as(archive: &Path, debug_apk: bool) -> R<usize> {
    let dir = stage().join("audit").join(archive.file_name().unwrap());
    extract(archive, &dir)?;
    let files = list_files(&dir).len();
    let name = archive.file_name().unwrap().to_string_lossy();
    let mut v = audit_package(&dir, &name, debug_apk);
    if name.ends_with(".apk")
        && !debug_apk
        && let Err(e) = apk_signature(&std::fs::read(archive).ctx("apk")?)
    {
        v.push(e.into());
    }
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
    let (flags, files): (Vec<&String>, Vec<&String>) = args.iter().partition(|a| a.starts_with("--"));
    if files.is_empty() || flags.iter().any(|f| *f != "--debug-apk") {
        return fail(2, "kullanım: cargo xtask audit:package [--debug-apk] <arşiv>...");
    }
    for a in files {
        audit_archive_as(Path::new(a), !flags.is_empty())?;
    }
    Ok(())
}

const DESKTOP_TARGETS: [&str; 3] = ["x86_64-unknown-linux-gnu", WINDOWS, "aarch64-apple-darwin"];
/// eframe features the desktop must be built with, by the crate each one brings in.
const DESKTOP_FEATURES: [(&str, &str); 2] = [("arboard", "sistem panosu"), ("accesskit_winit", "ekran okuyucu")];

/// `tree`: `cargo tree --prefix none` lines, `<crate> v<version> ...`.
fn missing_desktop_features(tree: &str) -> Vec<String> {
    DESKTOP_FEATURES
        .iter()
        .filter(|(krate, _)| !tree.lines().any(|l| l.starts_with(&format!("{krate} v"))))
        .map(|(krate, what)| format!("{what} ({krate})"))
        .collect()
}

/// `cargo tree` resolves features the way the build does; Cargo.lock and `cargo metadata` list
/// arboard even when nothing turns it on.
fn check_desktop_features(triple: &str) -> R<()> {
    let mut c = cargo("tree");
    c.args([
        "-p",
        "guide-desktop",
        "-e",
        "normal",
        "--prefix",
        "none",
        "--target",
        triple,
    ]);
    let missing = missing_desktop_features(&output(c)?);
    if missing.is_empty() {
        println!("masaüstü özellikleri tam: {triple}");
        Ok(())
    } else {
        fail(
            1,
            format!("guide-desktop {triple} derlemesinde yok: {}", missing.join(", ")),
        )
    }
}

pub fn audit_desktop_features() -> R<()> {
    DESKTOP_TARGETS.iter().try_for_each(|t| check_desktop_features(t))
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

/// Checksums of the files attached to a release: the packages and their SBOMs. Release assets have
/// no directories, so names are flat; licence trees travel inside the packages.
const RELEASE_SUMS: &str = "SHA256SUMS.txt";

fn release_sums(sums: &str) -> String {
    sums.lines()
        .filter_map(|l| l.split_once("  "))
        .filter_map(|(sha, file)| {
            let name = file.strip_prefix("SBOM/").unwrap_or(file);
            (!name.contains('/')).then(|| format!("{sha}  {name}\n"))
        })
        .collect()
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
                && s != RELEASE_SUMS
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
    write(&d.join(RELEASE_SUMS), release_sums(&sums))?;
    let manifest = json!({
        "product": "GUIDE", "version": version(), "generatedAt": now_rfc3339(),
        "sourceTree": {"algorithm": TREE_ALGORITHM, "valueNow": tree.0, "files": tree.1,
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
        "dist/SHA256SUMS ({} dosya, shasum -c geçti) ve dist/MANIFEST.json güncellendi; sürüme eklenecekler: dist/{RELEASE_SUMS} ve içindeki dosyalar (SBOM/ dahil)",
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
    let commit = source_commit(&root())?;
    let v = version();
    let tree = tree_digest()?;
    let source = provenance(&commit, &[ZIG]);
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
            "needed": elf_needed(&bin), "builtAt": now_rfc3339(), "treeDigest": tree.0, "commit": source["commit"], "tools": source["tools"], "embeddedPanelAssets": assets,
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
            "",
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
            "signing": "imzasız (SHA256SUMS)", "builtAt": now_rfc3339(), "treeDigestAtBuild": tree.0, "source": source, "crates": n, "licenseTextMissing": missing, "embeddedPanelAssets": assets,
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
    let commit = source_commit(&root())?;
    let mut done = vec![];
    let mut not_run = vec![];
    if !want("macos") {
    } else if cfg!(target_os = "macos") {
        macos(&commit)?;
        done.push("macOS arm64 zip/dmg");
    } else {
        not_run.push("macOS: yalnız macOS üzerinde paketlenir");
    }
    match if want("linux") {
        linux_desktop(&commit)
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
        windows(&commit)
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

fn macos(commit: &str) -> R<()> {
    check_desktop_features("aarch64-apple-darwin")?;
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
        "",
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
        "signing": "ad-hoc (codesign -s -), notarize edilmemiş — TEST PAKETİ", "builtAt": now_rfc3339(), "treeDigestAtBuild": tree.0, "source": provenance(commit, &[]), "crates": n, "licenseTextMissing": missing});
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

fn linux_desktop(commit: &str) -> R<()> {
    need_tool("cargo-zigbuild", "cargo install cargo-zigbuild")?;
    need_tool("zig", "brew install zig")?;
    let v = version();
    let tree = tree_digest()?;
    let (spec, triple) = LINUX_DESKTOP;
    check_desktop_features(triple)?;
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
        "",
        &s.join("LICENSES"),
        &s.join("SBOM/guide-desktop.cdx.json"),
    )?;
    let out = dist().join(format!("{name}.tar.gz"));
    tar_gz(&parent, &name, &out)?;
    audit_archive(&out)?;
    let common = json!({"platform": "Linux (Debian 12 / Ubuntu 22.04+)", "arch": "x86_64", "target": spec, "minGlibc": glibc, "needed": needed,
        "signing": "imzasız — TEST PAKETİ", "builtAt": now_rfc3339(), "treeDigestAtBuild": tree.0, "source": provenance(commit, &[ZIG]), "crates": n, "licenseTextMissing": missing});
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
        &tree_dir.join("usr/share/doc/guide-desktop").join(COMBINED),
        std::fs::read(s.join("LICENSES").join(COMBINED)).ctx(COMBINED)?,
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

fn windows(commit: &str) -> R<()> {
    need_tool("x86_64-w64-mingw32-gcc", "brew install mingw-w64")?;
    check_desktop_features(WINDOWS)?;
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
        "",
        &s.join("LICENSES"),
        &s.join("SBOM/guide-desktop.cdx.json"),
    )?;
    let out = dist().join(format!("{name}.zip"));
    zip_dir(&parent, &name, &out)?;
    audit_archive(&out)?;
    let msi_state = msi(&s, &name, &v, &os, &sub, &tree.0, commit)?;
    meta(
        &format!("{name}.zip"),
        json!({"platform": "Windows", "arch": "x86_64", "target": WINDOWS, "minOs": format!("Windows 10+ (PE OS {os}, alt sistem {sub})"),
        "signing": "imzasız (Authenticode yok) — TEST PAKETİ; SmartScreen uyarısı beklenir", "msi": msi_state,
        "builtAt": now_rfc3339(), "treeDigestAtBuild": tree.0, "source": provenance(commit, &[MINGW]), "crates": n, "licenseTextMissing": missing}),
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
fn msi(stage_dir: &Path, name: &str, v: &str, os: &str, sub: &str, tree: &str, commit: &str) -> R<String> {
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
            for want in ["guide-desktop.exe", "guide.exe", "README-TEST-PAKETI.txt", COMBINED] {
                if !txt.contains(want) {
                    return fail(1, format!("MSI File tablosunda {want} yok"));
                }
            }
            txt.lines().skip(3).count()
        }
        None => 0,
    };
    audit_archive(&out)?;
    meta(
        &format!("{name}.msi"),
        json!({"platform": "Windows", "arch": "x86_64", "target": WINDOWS, "minOs": format!("Windows 10+ (PE OS {os}, alt sistem {sub})"),
        "format": "MSI (wixl/msitools, WiX v3 alt kümesi: guide-desktop.wixl.wxs)", "fileTableRows": files,
        "signing": "imzasız (Authenticode yok) — TEST PAKETİ", "install": "ÇALIŞTIRILAMADI: Windows'ta kurulum denenmedi",
        "builtAt": now_rfc3339(), "treeDigestAtBuild": tree, "source": provenance(commit, &[MINGW])}),
    )?;
    println!(
        "{}  {}",
        out.display(),
        human(std::fs::metadata(&out).ctx("msi")?.len())
    );
    Ok(format!("{name}.msi (wixl, imzasız; kurulum ÇALIŞTIRILAMADI)"))
}

// ---------------------------------------------------------------- package:android

const ANDROID: (&str, &str) = ("aarch64-linux-android", "guide-mobile-core-android");

/// Direct Maven dependencies of the app, from its Gradle file. An unknown group stops the build:
/// somebody has to look up its licence first.
fn maven_list(gradle: &str) -> R<String> {
    let mut out = String::from("\nAndroid bileşenleri (Maven, doğrudan bağımlılıklar)\n");
    for l in gradle.lines().map(str::trim) {
        let coordinate = l
            .strip_prefix("implementation(\"")
            .or_else(|| l.strip_prefix("val bom = platform(\""))
            .and_then(|r| r.split('"').next());
        let Some(c) = coordinate else { continue };
        let license = if c.starts_with("androidx.") || c.starts_with("org.jetbrains.kotlin") {
            "Apache-2.0"
        } else if c.starts_with("net.java.dev.jna:") {
            "LGPL-2.1-or-later OR Apache-2.0"
        } else {
            return fail(
                1,
                format!("lisansı bilinmeyen Android bağımlılığı: {c} (xtask/src/pkg.rs maven_list)"),
            );
        };
        out.push_str(&format!("{c}: {license}\n"));
    }
    Ok(out)
}

/// Licences and SBOM of the Android core → `dir`/LICENSES, `dir`/sbom.cdx.json.
pub fn android_licences(dir: &Path) -> R<(usize, usize)> {
    let gradle = std::fs::read_to_string(root().join("mobile/android/app/build.gradle.kts")).ctx("build.gradle.kts")?;
    licences_and_sbom(
        ANDROID.0,
        &["guide-mobile-core"],
        ANDROID.1,
        &maven_list(&gradle)?,
        &dir.join("LICENSES"),
        &dir.join("sbom.cdx.json"),
    )
}

/// Take a signed release APK built by Gradle into dist/, with its licences and SBOM.
pub fn package_android(args: &[String]) -> R<()> {
    let [apk] = args else {
        return fail(2, "kullanım: cargo xtask package:android <imzalı-sürüm.apk>");
    };
    let apk = Path::new(apk);
    ensure_gitignore()?;
    let commit = source_commit(&root())?;
    audit_archive(apk)?;
    let tree = tree_digest()?.0;
    let dir = stage().join("apk");
    extract(apk, &dir)?;
    let text = std::fs::read_to_string(dir.join("assets").join(COMBINED)).ctx(COMBINED)?;
    if !text.contains(&format!("{TREE_LINE}{tree}")) {
        return fail(1, "APK başka bir kaynaktan derlenmiş; önce: cargo xtask mobile:android");
    }
    std::fs::remove_dir_all(&dir).ok();
    let name = format!("GUIDE_{}_android", version());
    let work = stage().join("android");
    fresh(&work)?;
    let (n, missing) = android_licences(&work)?;
    copy_dir(&work.join("LICENSES"), &dist().join("LICENSES").join(&name))?;
    write(
        &dist().join("SBOM").join(format!("{name}.cdx.json")),
        std::fs::read(work.join("sbom.cdx.json")).ctx("sbom")?,
    )?;
    let out = dist().join(format!("{name}.apk"));
    std::fs::copy(apk, &out).ctx("apk")?;
    meta(
        &format!("{name}.apk"),
        json!({"platform": "Android 8.0+", "arch": "arm64-v8a, x86_64", "target": ANDROID.0,
        "signing": "kurum anahtarıyla imzalı (apksigner verify --print-certs ile denetleyin)",
        "packagedAt": now_rfc3339(), "treeDigestAtBuild": tree, "source": provenance(&commit, &[]), "crates": n, "licenseTextMissing": missing}),
    )?;
    println!("{}", out.display());
    finalize_dist()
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

    fn licence_text() -> String {
        format!("{EUPL_MARK} v. 1.2\nÜçüncü taraf bileşenler\n")
    }

    /// A PE header with only the fields the audit reads.
    fn pe(subsystem: u16) -> Vec<u8> {
        let mut d = vec![0u8; 0x100];
        d[..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        d[0x40..0x44].copy_from_slice(b"PE\0\0");
        let at = 0x40 + 4 + 20 + 68;
        d[at..at + 2].copy_from_slice(&subsystem.to_le_bytes());
        d
    }

    /// Binary manifest: resource map [versionCode, debuggable] and one element with `debuggable`.
    fn axml(debuggable: Option<u32>) -> Vec<u8> {
        let chunk = |kind: u16, header: u16, body: &[u8]| {
            let mut c = vec![];
            c.extend(kind.to_le_bytes());
            c.extend(header.to_le_bytes());
            c.extend((8 + body.len() as u32).to_le_bytes());
            c.extend(body);
            c
        };
        let map: Vec<u8> = [0x0101_021bu32, 0x0101_000f]
            .iter()
            .flat_map(|i| i.to_le_bytes())
            .collect();
        let mut el = vec![0u8; 8];
        el.extend([0xffu8; 4]);
        el.extend(3u32.to_le_bytes());
        el.extend(
            [20u16, 20, debuggable.is_some() as u16, 0, 0, 0]
                .iter()
                .flat_map(|v| v.to_le_bytes()),
        );
        if let Some(value) = debuggable {
            el.extend(
                [0xffff_ffffu32, 1, 0xffff_ffff, 0x1200_0008, value]
                    .iter()
                    .flat_map(|v| v.to_le_bytes()),
            );
        }
        let body = [chunk(0x0180, 8, &map), chunk(0x0102, 16, &el)].concat();
        chunk(0x0003, 8, &body)
    }

    #[test]
    fn audit_needs_the_licence_file_in_deb_msi_and_apk() {
        let d = tmp("licence");
        write(&d.join("AndroidManifest.xml"), axml(None)).ok().unwrap();
        for name in ["a.deb", "a.msi", "a.apk", "a.zip"] {
            let v = audit_package(&d, name, false);
            assert!(v.len() == 1 && v[0].contains("LICENSES"), "{name}: {v:?}");
        }
        write(&d.join("doc/LICENSES.txt"), "boş").ok().unwrap();
        assert_eq!(audit_package(&d, "a.deb", false).len(), 1, "EUPL metni aranır");
        write(&d.join("doc/LICENSES.txt"), licence_text()).ok().unwrap();
        for name in ["a.deb", "a.msi", "a.apk"] {
            assert!(audit_package(&d, name, false).is_empty(), "{name}");
        }
        write(&d.join("LICENSES/LICENSE"), licence_text()).ok().unwrap();
        write(&d.join("LICENSES/THIRD-PARTY.md"), "").ok().unwrap();
        assert!(audit_package(&d, "a.zip", false).is_empty());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn audit_rejects_console_exe_debuggable_apk_and_builder_paths() {
        let d = tmp("release");
        write(&d.join("LICENSES.txt"), licence_text()).ok().unwrap();
        write(&d.join("guide.exe"), pe(3)).ok().unwrap();
        write(&d.join("guide-desktop.exe"), pe(2)).ok().unwrap();
        assert!(audit_package(&d, "a.msi", false).is_empty());
        write(&d.join("guide-desktop.exe"), pe(3)).ok().unwrap();
        let v = audit_package(&d, "a.msi", false);
        assert!(v.len() == 1 && v[0].contains("alt sistemi Some(3)"), "{v:?}");
        std::fs::remove_file(d.join("guide-desktop.exe")).unwrap();

        write(&d.join("bin/guide"), b"\x7fELF\0/Users/biri/proje/src/lib.rs\0")
            .ok()
            .unwrap();
        let v = audit_package(&d, "a.deb", false);
        assert!(v.len() == 1 && v[0].contains("/Users/biri"), "{v:?}");
        std::fs::remove_file(d.join("bin/guide")).unwrap();

        for (value, ok) in [(Some(u32::MAX), false), (Some(0), true), (None, true)] {
            write(&d.join("AndroidManifest.xml"), axml(value)).ok().unwrap();
            assert_eq!(audit_package(&d, "a.apk", false).is_empty(), ok, "{value:?}");
            assert!(audit_package(&d, "a.apk", true).is_empty(), "geliştirme kipi");
        }
        write(&d.join("AndroidManifest.xml"), "<manifest/>").ok().unwrap();
        assert!(
            !audit_package(&d, "a.apk", false).is_empty(),
            "okunamayan manifest geçti"
        );
        std::fs::remove_dir_all(d).unwrap();

        assert!(apk_signature(b"..APK Sig Block 42..CN=Kurum").is_ok());
        assert!(apk_signature(b"..APK Sig Block 42..CN=Android Debug").is_err());
        assert!(apk_signature(b"PK..").is_err());
    }

    #[test]
    fn desktop_without_clipboard_or_accesskit_is_refused() {
        let base = "guide-desktop v0.1.1 (/x)\naccesskit v0.24.0\negui-winit v0.38.1\n";
        assert_eq!(missing_desktop_features(base).len(), 2);
        let full = format!("{base}arboard v3.6.1\naccesskit_winit v0.32.0\n");
        assert!(missing_desktop_features(&full).is_empty());
    }

    #[test]
    fn licence_expressions_are_spdx() {
        assert_eq!(spdx("MIT/Apache-2.0"), "MIT OR Apache-2.0");
        assert_eq!(spdx("MIT / Apache-2.0"), "MIT OR Apache-2.0");
        assert_eq!(
            spdx("(MIT OR Apache-2.0) AND Unicode-3.0"),
            "(MIT OR Apache-2.0) AND Unicode-3.0"
        );
    }

    #[test]
    fn release_checksums_list_packages_and_sboms_by_plain_name() {
        let sums = "aa  GUIDE_1_linux_x86_64.tar.gz\nbb  LICENSES/x/LICENSE\ncc  SBOM/GUIDE_1_android.cdx.json\n";
        assert_eq!(
            release_sums(sums),
            "aa  GUIDE_1_linux_x86_64.tar.gz\ncc  GUIDE_1_android.cdx.json\n"
        );
    }

    /// Runs the real generator on this workspace (offline, no build).
    #[test]
    fn combined_licences_cover_every_crate_and_the_android_libraries() {
        let d = tmp("combined");
        let (n, _) = android_licences(&d).unwrap_or_else(|f| panic!("{}", f.msg));
        let text = std::fs::read_to_string(d.join("LICENSES").join(COMBINED)).unwrap();
        for want in [
            EUPL_MARK,
            "uniffi ",
            "MPL-2.0",
            "SIL OPEN FONT LICENSE",
            "net.java.dev.jna:jna",
            TREE_LINE,
        ] {
            assert!(text.contains(want), "{want}");
        }
        let bom = read_json(&d.join("sbom.cdx.json")).unwrap();
        let components = bom["components"].as_array().unwrap();
        assert_eq!(components.len(), n);
        for c in components {
            let e = c["licenses"][0]["expression"].as_str().unwrap();
            assert!(!e.contains('/'), "{e}");
            assert!(text.contains(&format!(
                "{} {}: {e}",
                c["name"].as_str().unwrap(),
                c["version"].as_str().unwrap()
            )));
        }
        assert!(maven_list("implementation(\"com.bilinmeyen:x:1\")").is_err());
        std::fs::remove_dir_all(d).unwrap();
    }
}
