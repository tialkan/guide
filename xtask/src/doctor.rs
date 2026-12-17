//! `cargo xtask doctor`: version, disk, port, certificates, clock, protected key store, platform,
//! sensors and cross-build tools. Exit 4 only when the Rust toolchain itself is missing; other
//! findings are reported as UYARI/YOK.

use crate::util::*;

fn line(state: &str, what: &str, detail: impl AsRef<str>) {
    println!("{state:<6} {what:<26} {}", detail.as_ref());
}

pub fn run() -> R<()> {
    let root = root();
    println!("GUIDE doctor — {}  (sürüm {})", now_rfc3339(), version());
    let rustc = probe("rustc", &["-V"]);
    let cargo = probe("cargo", &["-V"]);
    let want = std::fs::read_to_string(root.join("Cargo.toml"))
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("rust-version"))
                .map(|l| l.split('"').nth(1).unwrap_or("").to_owned())
        })
        .unwrap_or_default();
    line(
        if rustc.is_some() { "TAMAM" } else { "YOK" },
        "rustc",
        format!("{} (gereken ≥ {want})", rustc.clone().unwrap_or_default()),
    );
    line(
        if cargo.is_some() { "TAMAM" } else { "YOK" },
        "cargo",
        cargo.clone().unwrap_or_default(),
    );
    let targets = probe("rustup", &["target", "list", "--installed"])
        .unwrap_or_default()
        .replace('\n', ", ");
    line("BİLGİ", "rustup hedefleri", targets);

    for (label, p) in [("disk (depo)", root.clone()), ("disk (target)", target_dir())] {
        match free_bytes(&p) {
            Some(b) if b < MIN_FREE_GB * 1_000_000_000 => line(
                "UYARI",
                label,
                format!(
                    "{:.1} GB serbest < {MIN_FREE_GB} GB (derleme reddedilir)",
                    b as f64 / 1e9
                ),
            ),
            Some(b) => line(
                "TAMAM",
                label,
                format!("{:.1} GB serbest ({})", b as f64 / 1e9, p.display()),
            ),
            None => line("YOK", label, "df okunamadı"),
        }
    }

    match std::net::TcpListener::bind("127.0.0.1:8443") {
        Ok(_) => line("TAMAM", "port 127.0.0.1:8443", "boş"),
        Err(e) => {
            let who = probe("lsof", &["-nP", "-iTCP:8443", "-sTCP:LISTEN"]).unwrap_or_default();
            let who = who
                .lines()
                .nth(1)
                .unwrap_or("")
                .split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" pid ");
            line(
                "UYARI",
                "port 127.0.0.1:8443",
                format!("dolu ({e}) {who} — dev:up çalışıyorsa normal"),
            )
        }
    }

    let dev = root.join(".guide-dev");
    for (label, p) in [
        ("sunucu sertifikası", dev.join("data/pki/server.crt")),
        ("kurum CA (yerel)", dev.join("data/pki/ca.crt")),
        ("yönetici tarayıcı sert.", dev.join("admin/admin-browser.crt")),
    ] {
        if p.exists() {
            let end =
                probe("openssl", &["x509", "-noout", "-enddate", "-in", &p.to_string_lossy()]).unwrap_or_default();
            let ok = probe(
                "openssl",
                &["x509", "-noout", "-checkend", "2592000", "-in", &p.to_string_lossy()],
            )
            .is_some();
            line(
                if ok { "TAMAM" } else { "UYARI" },
                label,
                format!(
                    "{} {}{}",
                    p.strip_prefix(&root).unwrap_or(&p).display(),
                    end,
                    if ok { "" } else { " (30 günden az)" }
                ),
            );
        } else {
            line(
                "YOK",
                label,
                format!(
                    "{} — `cargo xtask dev:init`",
                    p.strip_prefix(&root).unwrap_or(&p).display()
                ),
            );
        }
    }

    let tz = probe("date", &["+%Z %z"]).unwrap_or_default();
    let ntp = if cfg!(target_os = "linux") {
        probe("timedatectl", &["show", "-p", "NTPSynchronized", "--value"])
            .map(|v| format!("NTP eşitlendi: {v}"))
            .unwrap_or_else(|| "timedatectl yok".into())
    } else {
        "eşitleme durumu root olmadan okunamıyor (systemsetup); edge saat denetimi /health/ready içinde".into()
    };
    line("BİLGİ", "saat", format!("{} UTC, yerel {tz}; {ntp}", now_rfc3339()));

    if cfg!(target_os = "macos") {
        match probe("security", &["default-keychain"]) {
            Some(k) => line("TAMAM", "Anahtar Zinciri", k.trim().trim_matches('"')),
            None => line("YOK", "Anahtar Zinciri", "security default-keychain başarısız"),
        }
    } else if cfg!(target_os = "linux") {
        let bus = std::env::var("DBUS_SESSION_BUS_ADDRESS").is_ok();
        let svc = probe("busctl", &["--user", "status", "org.freedesktop.secrets"]).is_some();
        line(
            if svc { "TAMAM" } else { "UYARI" },
            "Secret Service",
            format!("oturum veri yolu: {bus}, org.freedesktop.secrets: {svc} (masaüstü için gerekli; edge kullanmaz)"),
        );
    }

    let platform = probe("uname", &["-srm"]).unwrap_or_default();
    let os = if cfg!(target_os = "macos") {
        probe("sw_vers", &["-productVersion"]).map(|v| format!("macOS {v}"))
    } else {
        std::fs::read_to_string("/etc/os-release").ok().and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("PRETTY_NAME="))
                .map(|l| l[12..].trim_matches('"').to_owned())
        })
    };
    let model = std::fs::read_to_string("/proc/device-tree/model")
        .ok()
        .map(|m| m.trim_end_matches('\0').to_owned())
        .or_else(|| probe("sysctl", &["-n", "hw.model"]));
    line(
        "BİLGİ",
        "platform",
        format!(
            "{platform} | {} | {}",
            os.unwrap_or_default(),
            model.unwrap_or_default()
        ),
    );
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0);
    let mem = probe("sysctl", &["-n", "hw.memsize"])
        .and_then(|m| m.parse::<u64>().ok())
        .or_else(|| {
            std::fs::read_to_string("/proc/meminfo").ok().and_then(|t| {
                t.lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
                    .map(|k| k * 1024)
            })
        });
    line(
        "BİLGİ",
        "donanım",
        format!("{cpus} çekirdek, {:.1} GB bellek", mem.unwrap_or(0) as f64 / 1e9),
    );

    let zones: Vec<String> = (0..8)
        .filter_map(|i| {
            let t = std::fs::read_to_string(format!("/sys/class/thermal/thermal_zone{i}/temp")).ok()?;
            Some(format!("zone{i}={:.1}°C", t.trim().parse::<f64>().ok()? / 1000.0))
        })
        .collect();
    if !zones.is_empty() {
        line("TAMAM", "sıcaklık sensörü", zones.join(", "));
    } else if cfg!(target_os = "macos") {
        let therm = probe("pmset", &["-g", "therm"])
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("level") || l.contains("No thermal"))
            .collect::<Vec<_>>()
            .join("; ");
        line(
            "UYARI",
            "sıcaklık sensörü",
            format!(
                "/sys/class/thermal yok; pmset: {therm}. Ayrıntılı sıcaklık/enerji: powermetrics (root) — bench enerji alanı null"
            ),
        );
    } else {
        line("YOK", "sıcaklık sensörü", "/sys/class/thermal okunamadı");
    }
    let energy =
        std::path::Path::new("/sys/class/powercap").exists() || std::path::Path::new("/sys/class/hwmon").exists();
    line(
        "BİLGİ",
        "enerji ölçümü",
        if energy {
            "powercap/hwmon var (Pi 5: harici USB-C ölçer önerilir)"
        } else {
            "yazılım sensörü yok; harici ölçer gerekir"
        },
    );

    for (tool, why) in [
        ("zig", "Pi/Linux çapraz bağlama (cargo zigbuild)"),
        ("cargo-zigbuild", "package:edge, Linux masaüstü"),
        ("x86_64-w64-mingw32-gcc", "Windows paketi (brew install mingw-w64)"),
        ("openssl", "dev:init .p12, sertifika tarihi"),
        ("curl", "dev:init / bench yönetim API (mTLS)"),
        ("sqlite3", "kabul sürücüsü bağımsız DB okuması"),
        ("hdiutil", "macOS .dmg"),
        ("dpkg-deb", "Linux .deb (yoksa xtask ar+tar ile üretir)"),
        ("wix", "Windows MSI (yoksa ÇALIŞTIRILAMADI)"),
        ("shasum", "SHA256SUMS bağımsız doğrulama"),
    ] {
        match which(tool) {
            Some(p) => {
                let v = probe(tool, &["--version"])
                    .or_else(|| probe(tool, &["version"]))
                    .unwrap_or_default();
                line(
                    "TAMAM",
                    tool,
                    format!("{} {}", p.display(), v.lines().next().unwrap_or("")),
                );
            }
            None => line("YOK", tool, why),
        }
    }
    if rustc.is_none() || cargo.is_none() {
        return fail(4, "Rust araç zinciri yok");
    }
    Ok(())
}
