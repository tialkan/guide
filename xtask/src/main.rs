//! `cargo xtask <komut>` — GUIDE ortak komut arayüzü (kılavuz 9; pnpm yerine). README'de her
//! komutun önkoşulu, çıktısı, başarısızlık kodu ve temizleme yöntemi var.

mod bench;
mod dev;
mod doctor;
mod mobile;
mod pkg;
mod util;
mod verify;

use std::process::Command;

use serde_json::json;
use util::*;

const USAGE: &str = "kullanım: cargo xtask <komut> [seçenekler]

  doctor                         ortam denetimi (sürüm, disk, port, sertifika, saat, anahtar deposu, sensör, araçlar)
  dev:init                       yerel CA + ara CA + sunucu + yönetici tarayıcı sertifikası + ilk yönetici + alice/bob kodları
  dev:up | dev:down              yerel edge'i arka planda başlat (hazırı bekler) / durdur (veri kalır)
  dev:desktop --profile <ad>     masaüstü uygulamasını yerel profille aç
  dev:code --profile <ad>        süresi dolan tek kullanımlık kayıt kodunu yenile (≤ 1 saat geçerli)
  lint | typecheck               clippy (-D warnings) | cargo check --workspace --all-targets
  test:unit | test:contracts | test:integration | test:controls | test:e2e
  build                          release ikilileri (guide-edge, guide, guide-desktop; bu makine)
  mobile:ios [--debug]           guide-mobile-core XCFramework (cihaz + simülatör) + Swift bağlayıcıları → mobile/ios/Generated/
  mobile:android [--debug]       NDK ile .so (arm64-v8a, x86_64) + Kotlin bağlayıcıları → mobile/android/app/src/main/ (NDK yoksa çıkış 4)
  package:edge                   dist/guide-edge_<sürüm>_{arm64,amd64}.tar.gz (+ lisans, SBOM, içerik denetimi)
  package:desktop [--only macos|linux|windows]   dist/ macOS zip/dmg, Linux tar.gz/deb, Windows zip
  package:android <apk>          Gradle'ın imzaladığı sürüm APK'sını denetleyip dist/ altına alır (+ lisans, SBOM)
  audit:hygiene                  F-21/F-26: .env depo dışı mı, üretim derlemesinde `testing` özelliği kapalı mı
  audit:package [--debug-apk] <dosya>...   paket içerik denetimi (sır, .env, DB, log, derleme yolu yok; lisans var;
                                 Windows pencere programı; APK debuggable değil. --debug-apk: yalnız geliştirme derlemesi)
  audit:desktop-features         üç masaüstü hedefinde sistem panosu ve ekran okuyucu derlemede mi
  acceptance --suite local | --case Txx [--report]
  bench --profile smoke|remote   bu makine | uzak edge (seçenekler: bench.rs); pi-full ve soak yalnız ÇALIŞTIRILAMADI kaydı yazar
  report [--json]                son koşuların özeti
  verify:acceptance              son yerel kabul koşusunda listede olmayan KISMİ ya da başarısız durum varsa 1
  verify:release --scope local|full";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().cloned() else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    let rest = &args[1..];
    let r = match cmd.as_str() {
        "doctor" => doctor::run(),
        "dev:init" => dev::init(),
        "dev:up" => dev::up(),
        "dev:down" => dev::down(),
        "dev:desktop" => dev::desktop(rest),
        "dev:code" => dev::code(rest),
        "lint" => record(
            "lint",
            cargo_with(&["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]),
        ),
        "typecheck" => record("typecheck", cargo_with(&["check", "--workspace", "--all-targets"])),
        "test:unit" => record("test-unit", cargo_with(&["test", "--workspace", "--lib", "--bins"])),
        "test:contracts" => test_contracts(),
        "test:integration" => test_integration(),
        "test:controls" => record(
            "test-controls",
            cargo_with(&[
                "test",
                "-p",
                "guide",
                "--test",
                "guide",
                "--",
                "identity::",
                "hardening::",
                "issuing_ca::",
                "ldap::",
                "panel::",
                "findings::",
                "review::",
            ]),
        ),
        "test:e2e" => acceptance(&["--suite".into(), "local".into(), "--report".into()]),
        "acceptance" => acceptance(rest),
        "build" => build(),
        "mobile:ios" => mobile::ios(rest),
        "mobile:android" => mobile::android(rest),
        "package:edge" => pkg::package_edge(),
        "package:desktop" => pkg::package_desktop(rest),
        "package:android" => pkg::package_android(rest),
        "audit:desktop-features" => pkg::audit_desktop_features(),
        "audit:package" => pkg::audit_cmd(rest),
        "audit:hygiene" => hygiene(),
        "bench" => bench::run(rest),
        "report" => report(rest),
        "verify:acceptance" => verify::acceptance(),
        "verify:release" => verify::run(rest),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        other => fail(2, format!("bilinmeyen komut: {other}\n{USAGE}")),
    };
    if let Err(f) = r {
        eprintln!("HATA ({}): {}", f.code, f.msg);
        std::process::exit(f.code);
    }
}

/// F-21: `.env` is ignored; F-26: the `app` library linked into `guide-edge` is compiled
/// without the `testing` feature. Dead-code stripping hides unused symbols from `nm`, so the
/// features cargo actually passed for the `app` artifact are read, with a positive control.
fn hygiene() -> R<()> {
    let ignore = std::fs::read_to_string(root().join(".gitignore")).unwrap_or_default();
    if !ignore.lines().any(|l| l.trim() == ".env") {
        return fail(1, ".gitignore `.env` satırını içermiyor");
    }
    let app_features = |extra: &[&str]| -> R<Vec<String>> {
        let mut args = vec!["build", "-p", "guide", "--bin", "guide-edge", "--message-format=json"];
        args.extend_from_slice(extra);
        let out = output(cargo_with(&args))?;
        Ok(out
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|v| v["reason"] == "compiler-artifact" && v["target"]["name"] == "app")
            .flat_map(|v| v["features"].as_array().cloned().unwrap_or_default())
            .filter_map(|f| f.as_str().map(String::from))
            .collect())
    };
    if !app_features(&["--features", "testing"])?.iter().any(|f| f == "testing") {
        return fail(
            1,
            "pozitif kontrol başarısız: `--features testing` görünmüyor; denetim anlamsız",
        );
    }
    if app_features(&[])?.iter().any(|f| f == "testing") {
        return fail(1, "guide-edge `testing` özelliğiyle derleniyor (F-26)");
    }
    println!("hijyen: .env depo dışı; guide-edge `testing` özelliği olmadan derleniyor");
    Ok(())
}

fn cargo_with(args: &[&str]) -> Command {
    let mut c = cargo(args[0]);
    c.args(&args[1..]);
    c
}

/// Run a test command and keep its result as evidence for `verify:release`
/// (`artifacts/tests/<name>.json`: command, exit code, time, source tree digest).
fn record(name: &str, c: Command) -> R<()> {
    record_many(name, vec![c])
}

fn record_many(name: &str, cmds: Vec<Command>) -> R<()> {
    let started = now_rfc3339();
    let tree = tree_digest()?;
    let mut shown = vec![];
    let mut result = Ok(());
    for c in cmds {
        shown.push(show(&c));
        result = run(c);
        if result.is_err() {
            break;
        }
    }
    let code = if result.is_ok() { 0 } else { 1 };
    let ev = json!({"name": name, "commands": shown, "exitCode": code, "startedAt": started, "endedAt": now_rfc3339(),
        "treeDigest": tree.0, "host": host_triple()});
    write(
        &root().join(format!("artifacts/tests/{name}.json")),
        serde_json::to_string_pretty(&ev).unwrap(),
    )?;
    eprintln!("kanıt: artifacts/tests/{name}.json (çıkış {code})");
    result
}

fn test_contracts() -> R<()> {
    let mut py = Command::new("python3");
    py.current_dir(root())
        .args(["docs/crypto/verify_vectors.py", "crates/guide-crypto/tests/vectors"]);
    record_many(
        "test-contracts",
        vec![
            cargo_with(&["test", "-p", "guide-contracts"]),
            cargo_with(&["test", "-p", "guide-crypto", "--test", "protocol"]),
            py,
        ],
    )
}

fn test_integration() -> R<()> {
    record_many(
        "test-integration",
        vec![
            cargo_with(&["test", "-p", "guide", "--test", "guide"]),
            cargo_with(&["test", "-p", "guide-system", "--test", "client"]),
            cargo_with(&["test", "-p", "guide-mobile-core", "--test", "e2e_edge"]),
        ],
    )
}

/// The acceptance driver builds `target/debug/guide-edge` itself; an inherited CARGO_TARGET_DIR
/// would make it test a different (stale) binary, so it is removed here.
fn acceptance(args: &[String]) -> R<()> {
    if args.is_empty() {
        return fail(
            2,
            "kullanım: cargo xtask acceptance --suite local | --case Txx [--report]",
        );
    }
    let mut c = cargo("run");
    c.env_remove("CARGO_TARGET_DIR")
        .args(["-q", "-p", "guide-system", "--bin", "acceptance", "--"])
        .args(args);
    run(c)
}

/// Release binaries for this machine.
pub fn build() -> R<()> {
    disk_guard("build")?;
    for (p, b) in [
        ("guide", "guide-edge"),
        ("guide-client", "guide"),
        ("guide-desktop", "guide-desktop"),
    ] {
        run(cargo_with(&["build", "--release", "-p", p, "--bin", b]))?;
        let path = target_dir().join("release").join(b);
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        println!("{}  {}  {}", path.display(), human(size), sha256_file(&path)?);
    }
    Ok(())
}

/// Last runs: acceptance (`results.json`) and bench (`summary.json`).
fn report(args: &[String]) -> R<()> {
    let dir = root().join("artifacts/runs");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .ctx("artifacts/runs")?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names.reverse();
    let mut rows = vec![];
    for n in names.iter().take(30) {
        let d = dir.join(n);
        if let Some(v) = read_json(&d.join("results.json")) {
            rows.push(json!({"run": n, "kind": "acceptance", "command": v["command"], "summary": v["summary"], "exitCode": v["exitCode"], "treeDigest": v["treeDigest"]["value"], "path": format!("artifacts/runs/{n}/results.json")}));
        } else if let Some(v) = read_json(&d.join("summary.json")) {
            rows.push(json!({"run": n, "kind": "bench", "profile": v["profile"], "status": v["status"], "summary": v["paths"], "treeDigest": v["treeDigest"], "path": format!("artifacts/runs/{n}/summary.json")}));
        }
    }
    let tests: Vec<_> = std::fs::read_dir(root().join("artifacts/tests"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| read_json(&e.path()))
        .collect();
    let out =
        json!({"generatedAt": now_rfc3339(), "currentTreeDigest": tree_digest()?.0, "runs": rows, "tests": tests});
    write(
        &root().join("artifacts/report.json"),
        serde_json::to_string_pretty(&out).unwrap(),
    )?;
    if args.iter().any(|a| a == "--json") {
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return Ok(());
    }
    println!("güncel ağaç özeti: {}", out["currentTreeDigest"].as_str().unwrap_or(""));
    for r in out["runs"].as_array().unwrap() {
        let s = &r["summary"];
        let summary = if r["kind"] == "acceptance" {
            format!(
                "geçti {} kısmi {} başarısız {} çalıştırılamadı {}",
                s["pass"], s["partial"], s["fail"], s["notRun"]
            )
        } else {
            format!(
                "{} {}",
                r["profile"].as_str().unwrap_or(""),
                r["status"].as_str().unwrap_or("")
            )
        };
        println!(
            "{:<40} {:<10} {}",
            r["run"].as_str().unwrap_or(""),
            r["kind"].as_str().unwrap_or(""),
            summary
        );
    }
    for t in out["tests"].as_array().unwrap() {
        println!(
            "test {:<20} çıkış {} {}",
            t["name"].as_str().unwrap_or(""),
            t["exitCode"],
            t["endedAt"].as_str().unwrap_or("")
        );
    }
    println!("makine okunur: artifacts/report.json");
    Ok(())
}
