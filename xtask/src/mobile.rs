//! `mobile:ios` / `mobile:android` (ADR 0011): build `guide-mobile-core` for the device targets and
//! generate the UniFFI bindings next to the native projects under `mobile/`.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::util::*;

const CRATE: &str = "guide-mobile-core";
const LIB: &str = "guide_mobile_core";
const IOS_TARGETS: &[&str] = &["aarch64-apple-ios", "aarch64-apple-ios-sim"];
/// (rust target, Android ABI directory, clang target prefix)
const ANDROID_TARGETS: &[(&str, &str, &str)] = &[
    ("aarch64-linux-android", "arm64-v8a", "aarch64-linux-android"),
    ("x86_64-linux-android", "x86_64", "x86_64-linux-android"),
];
/// Lowest Android API level the app supports (clang wrapper suffix).
const ANDROID_API: u32 = 26;

struct Opts {
    profile: &'static str,
}

fn opts(args: &[String]) -> R<Opts> {
    let mut o = Opts { profile: "release" };
    for a in args {
        match a.as_str() {
            "--debug" => o.profile = "debug",
            other => return fail(2, format!("bilinmeyen seçenek: {other} (yalnız --debug)")),
        }
    }
    Ok(o)
}

fn need_target(target: &str) -> R<()> {
    let installed = probe("rustup", &["target", "list", "--installed"]).unwrap_or_default();
    if installed.lines().any(|l| l.trim() == target) {
        Ok(())
    } else {
        fail(4, format!("rustup hedefi yok: {target} — `rustup target add {target}`"))
    }
}

fn build_lib(target: &str, o: &Opts, env: &[(String, String)], rustflags: &[&str]) -> R<PathBuf> {
    need_target(target)?;
    let mut c = dist_cargo("build", target, rustflags)?;
    c.args(["-p", CRATE, "--lib", "--target", target]);
    if o.profile == "release" {
        c.arg("--release");
    }
    c.envs(env.iter().map(|(k, v)| (k, v)));
    if target.contains("apple-ios") {
        // Match the app's deployment target (iOS 17), or the linker warns and older devices fail.
        c.env("IPHONEOS_DEPLOYMENT_TARGET", "17.0");
    }
    run(c)?;
    Ok(target_dir().join(target).join(o.profile))
}

/// Host cdylib (bindgen library mode reads the UniFFI metadata from it) → generated sources.
fn bindings(language: &str, out: &Path) -> R<()> {
    run({
        let mut c = cargo("build");
        c.args(["-p", CRATE, "--lib"]);
        c
    })?;
    let ext = if cfg!(target_os = "macos") { "dylib" } else { "so" };
    let lib = target_dir().join("debug").join(format!("lib{LIB}.{ext}"));
    std::fs::create_dir_all(out).ctx("çıktı dizini")?;
    let mut c = cargo("run");
    c.args([
        "-q",
        "-p",
        CRATE,
        "--features",
        "bindgen",
        "--bin",
        "uniffi-bindgen",
        "--",
    ])
    .args(["generate", "--library"])
    .arg(&lib)
    .args(["--language", language, "--out-dir"])
    .arg(out);
    run(c)
}

pub fn ios(args: &[String]) -> R<()> {
    let o = opts(args)?;
    if !cfg!(target_os = "macos") {
        return fail(4, "mobile:ios yalnız macOS'ta (Xcode) çalışır");
    }
    need_tool("xcodebuild", "Xcode kurun (xcode-select --install yetmez)")?;
    disk_guard("mobile:ios")?;
    let generated = root().join("mobile/ios/Generated");
    let staging = target_dir().join("mobile/ios");
    let _ = std::fs::remove_dir_all(&staging);
    bindings("swift", &staging.join("bindings"))?;

    // XCFramework headers: the C header plus a module map named the way Xcode expects.
    let headers = staging.join("headers");
    std::fs::create_dir_all(&headers).ctx("headers")?;
    let ffi = format!("{LIB}FFI");
    std::fs::copy(
        staging.join(format!("bindings/{ffi}.h")),
        headers.join(format!("{ffi}.h")),
    )
    .ctx("FFI başlığı")?;
    std::fs::copy(
        staging.join(format!("bindings/{ffi}.modulemap")),
        headers.join("module.modulemap"),
    )
    .ctx("modulemap")?;

    let mut xc = Command::new("xcodebuild");
    xc.arg("-create-xcframework");
    for t in IOS_TARGETS {
        let dir = build_lib(t, &o, &[], &[])?;
        xc.arg("-library").arg(dir.join(format!("lib{LIB}.a")));
        xc.arg("-headers").arg(&headers);
    }
    let framework = generated.join("GuideMobileCore.xcframework");
    let _ = std::fs::remove_dir_all(&framework);
    std::fs::create_dir_all(&generated).ctx("mobile/ios/Generated")?;
    xc.arg("-output").arg(&framework);
    run(xc)?;
    std::fs::copy(
        staging.join(format!("bindings/{LIB}.swift")),
        generated.join(format!("{LIB}.swift")),
    )
    .ctx("Swift bağlayıcısı")?;
    let _ = std::fs::remove_dir_all(&staging);
    println!(
        "mobile:ios tamam ({}): {} ve {}",
        o.profile,
        framework.display(),
        generated.join(format!("{LIB}.swift")).display()
    );
    Ok(())
}

/// `$ANDROID_NDK_HOME`, else the newest `<sdk>/ndk/<version>`.
fn find_ndk() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("ANDROID_NDK_HOME").map(PathBuf::from)
        && p.is_dir()
    {
        return Some(p);
    }
    let sdk = std::env::var_os("ANDROID_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Android/sdk")))?;
    let mut v: Vec<PathBuf> = std::fs::read_dir(sdk.join("ndk"))
        .ok()?
        .flatten()
        .map(|e| e.path())
        .collect();
    v.sort();
    v.pop()
}

pub fn android(args: &[String]) -> R<()> {
    let o = opts(args)?;
    let Some(ndk) = find_ndk() else {
        return fail(
            4,
            "Android NDK bulunamadı: ANDROID_NDK_HOME tanımlayın ya da Android Studio > SDK Manager > \
             NDK (Side by side) kurun (~/Library/Android/sdk/ndk/<sürüm>)",
        );
    };
    let host = if cfg!(target_os = "macos") {
        "darwin-x86_64"
    } else {
        "linux-x86_64"
    };
    let bin = ndk.join("toolchains/llvm/prebuilt").join(host).join("bin");
    if !bin.is_dir() {
        return fail(4, format!("NDK araç zinciri yok: {}", bin.display()));
    }
    disk_guard("mobile:android")?;
    let app = root().join("mobile/android/app/src/main");
    for (target, abi, clang) in ANDROID_TARGETS {
        let cc = bin.join(format!("{clang}{ANDROID_API}-clang"));
        let key = target.replace('-', "_");
        let env = vec![
            (
                format!("CARGO_TARGET_{}_LINKER", key.to_uppercase()),
                cc.display().to_string(),
            ),
            (format!("CC_{key}"), cc.display().to_string()),
            (format!("AR_{key}"), bin.join("llvm-ar").display().to_string()),
        ];
        // 16 KB page-size devices (Android 15+, Play requirement for targetSdk 35+).
        let dir = build_lib(target, &o, &env, &["-C", "link-arg=-Wl,-z,max-page-size=16384"])?;
        let dest = app.join("jniLibs").join(abi);
        std::fs::create_dir_all(&dest).ctx("jniLibs")?;
        std::fs::copy(dir.join(format!("lib{LIB}.so")), dest.join(format!("lib{LIB}.so"))).ctx(".so")?;
    }
    bindings("kotlin", &app.join("java"))?;
    fix_kotlin_message(&app.join("java/uniffi").join(LIB).join(format!("{LIB}.kt")))?;
    // The APK carries the licence notices as an asset (NOTICE.md, tedarik-5).
    let work = target_dir().join("mobile/android");
    crate::pkg::android_licences(&work)?;
    let assets = app.join("assets");
    std::fs::create_dir_all(&assets).ctx("assets")?;
    let file = crate::pkg::COMBINED;
    std::fs::copy(work.join("LICENSES").join(file), assets.join(file)).ctx(file)?;
    println!("mobile:android tamam ({}): {}", o.profile, app.display());
    Ok(())
}

/// UniFFI's Kotlin generator emits an error variant with a field named `message` as both a
/// constructor `val message` and an `override val message get()`, which Kotlin rejects as an
/// ambiguous overload. Make the field itself the override (the exception message is then the
/// plain Turkish text) and drop the generated getter.
fn fix_kotlin_message(path: &Path) -> R<()> {
    let src = std::fs::read_to_string(path).ctx("kotlin bindings")?;
    let mut out: Vec<String> = Vec::new();
    let mut field: Option<usize> = None;
    let mut skip_getter = false;
    for line in src.lines() {
        let t = line.trim();
        if skip_getter {
            skip_getter = false;
            if t.starts_with("get() =") {
                continue;
            }
        }
        if t.starts_with("val `message`: kotlin.String") {
            field = Some(out.len());
        } else if t.starts_with("class ") || t.starts_with("data class ") {
            field = None;
        } else if t == "override val message"
            && let Some(i) = field.take()
        {
            out[i] = out[i].replacen("val `message`", "override val `message`", 1);
            skip_getter = true;
            continue;
        }
        out.push(line.to_owned());
    }
    std::fs::write(path, out.join("\n") + "\n").ctx("kotlin bindings")
}
