//! Local development environment under `.guide-dev/` (gitignored):
//!   ca-offline/      root CA (pki:init --root) — the "offline" CA; never inside data/
//!   data/            GUIDE_DATA_DIR (DB, pki/server.*, keys/issuing-ca.*, audit key)
//!   admin/           administrator browser certificate (+ .p12 for browser import)
//!   secrets.json     0600: APP_KEY, admin password, alice/bob passwords and enrollment codes
//!   edge.pid / edge.log
//! Re-running dev:init never changes existing secrets. Certificate verification stays on.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::util::*;

pub const LISTEN: &str = "127.0.0.1:8443";

pub fn dev_dir() -> PathBuf {
    root().join(".guide-dev")
}

/// An edge instance (dev or bench): binary + directories + environment.
pub struct Edge {
    pub bin: PathBuf,
    pub base: PathBuf,
    pub listen: String,
    pub app_key: String,
    pub min_free_percent: String,
}

impl Edge {
    pub fn data(&self) -> PathBuf {
        self.base.join("data")
    }
    pub fn ca_dir(&self) -> PathBuf {
        self.base.join("ca-offline")
    }
    pub fn ca_cert(&self) -> PathBuf {
        self.data().join("pki/ca.crt")
    }
    pub fn admin_cert(&self) -> PathBuf {
        self.base.join("admin/admin-browser.crt")
    }
    pub fn admin_key(&self) -> PathBuf {
        self.base.join("admin/admin-browser.key")
    }
    pub fn url(&self) -> String {
        format!("https://{}", self.listen)
    }

    /// Explicit environment only (as the acceptance harness): no inherited secrets or .env.
    pub fn cmd(&self) -> Command {
        let mut c = Command::new(&self.bin);
        let db = self.data().join("guide.sqlite");
        c.env_clear()
            .current_dir(&self.base)
            .env("PATH", "/usr/bin:/bin")
            .env("APP_ENV", "local")
            .env("APP_DEBUG", "false")
            .env("APP_KEY", &self.app_key)
            .env("LOG_CHANNEL", "stderr")
            .env("LOG_LEVEL", "info")
            .env("DB_CONNECTION", "sqlite")
            .env(
                "DATABASE_URL",
                format!(
                    "sqlite://{}?mode=rwc&journal_mode=wal&synchronous=full&busy_timeout=5000",
                    db.display()
                ),
            )
            .env("GUIDE_DATA_DIR", self.data())
            .env("GUIDE_LISTEN", &self.listen)
            .env("GUIDE_MIN_FREE_PERCENT", &self.min_free_percent);
        c
    }

    pub fn exec(&self, args: &[&str], stdin: Option<&str>) -> R<String> {
        let mut c = self.cmd();
        c.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut ch = c.spawn().ctx("guide-edge")?;
        if let Some(s) = stdin {
            ch.stdin
                .as_mut()
                .unwrap()
                .write_all(format!("{s}\n").as_bytes())
                .ctx("stdin")?;
        }
        drop(ch.stdin.take());
        let out = ch.wait_with_output().ctx("guide-edge")?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if !out.status.success() {
            return fail(
                1,
                format!(
                    "guide-edge {} → {}: {}",
                    args.first().unwrap_or(&""),
                    out.status,
                    text.trim()
                ),
            );
        }
        Ok(text)
    }

    /// migrate (twice: idempotent), offline root CA, issuing CA (ADR 0005), admin browser cert.
    /// Each step is skipped when its output already exists.
    pub fn pki_and_migrate(&self) -> R<()> {
        std::fs::create_dir_all(self.data()).ctx("data")?;
        std::fs::create_dir_all(self.base.join("admin")).ctx("admin")?;
        for _ in 0..2 {
            self.exec(&["migrate", "--force"], None)?;
        }
        let ca = self.ca_dir().display().to_string();
        self.exec(&["pki:init", "--ca-dir", &ca, "--root"], None)?;
        if !self.data().join("keys/issuing-ca.key").exists() {
            self.exec(&["pki:issue-intermediate", "--ca-dir", &ca, "--days", "365"], None)?;
        }
        if !self.admin_cert().exists() {
            let out = self.admin_cert().display().to_string();
            self.exec(
                &[
                    "pki:issue-device",
                    "--label",
                    "admin-browser",
                    "--out",
                    &out,
                    "--ca-dir",
                    &ca,
                    "--allow-ca-host-key",
                ],
                None,
            )?;
        }
        Ok(())
    }

    pub fn curl(&self) -> Command {
        let mut c = Command::new("curl");
        c.args(["-sS", "--max-time", "30", "--cacert"])
            .arg(self.ca_cert())
            .arg("--cert")
            .arg(self.admin_cert())
            .arg("--key")
            .arg(self.admin_key());
        c
    }

    pub fn ready(&self) -> bool {
        let mut c = Command::new("curl");
        c.args(["-fsS", "--max-time", "2", "--cacert"])
            .arg(self.ca_cert())
            .arg(format!("{}/api/v1/health/ready", self.url()));
        c.stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// `serve` in its own session (survives the xtask process), logs to `log`.
    pub fn spawn_serve(&self, log: &Path) -> R<u32> {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .ctx("log")?;
        let mut c = self.cmd();
        c.arg("serve")
            .stdin(Stdio::null())
            .stdout(f.try_clone().ctx("log")?)
            .stderr(f);
        unsafe {
            use std::os::unix::process::CommandExt;
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let ch = c.spawn().ctx("serve")?;
        Ok(ch.id())
    }

    pub fn wait_ready(&self, pid: u32, secs: u64) -> R<()> {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < deadline {
            if self.ready() {
                return Ok(());
            }
            if !alive(pid) {
                return fail(1, "edge erken çıktı (logu okuyun)");
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        fail(1, format!("edge {secs} sn içinde hazır olmadı"))
    }

    pub fn api(&self, method: &str, path: &str, token: Option<&str>, body: Option<&Value>) -> R<(u16, Value)> {
        let mut c = self.curl();
        c.args([
            "-X",
            method,
            "-w",
            "\n%{http_code}",
            "-H",
            "content-type: application/json",
        ]);
        if let Some(t) = token {
            c.arg("-H").arg(format!("authorization: Bearer {t}"));
        }
        if body.is_some() {
            // Body through stdin: secrets never appear in the process list.
            c.args(["--data-binary", "@-"]);
            c.stdin(Stdio::piped());
        }
        c.arg(format!("{}/api/v1{path}", self.url())).stdout(Stdio::piped());
        let mut ch = c.spawn().ctx("curl")?;
        if let Some(b) = body {
            ch.stdin
                .as_mut()
                .unwrap()
                .write_all(b.to_string().as_bytes())
                .ctx("curl stdin")?;
        }
        drop(ch.stdin.take());
        let out = ch.wait_with_output().ctx("curl")?;
        let text = String::from_utf8_lossy(&out.stdout);
        let (body, code) = text.rsplit_once('\n').unwrap_or(("", &text));
        let code: u16 = code.trim().parse().unwrap_or(0);
        Ok((code, serde_json::from_str(body).unwrap_or(Value::Null)))
    }

    pub fn login(&self, password: &str) -> R<String> {
        let (code, v) = self.api(
            "POST",
            "/auth/login",
            None,
            Some(&json!({"username": "admin", "password": password})),
        )?;
        if code != 200 {
            return fail(1, format!("yönetici girişi {code}: {v}"));
        }
        Ok(v["accessToken"].as_str().unwrap_or_default().to_owned())
    }

    pub fn create_user(&self, token: &str, name: &str, password: &str) -> R<String> {
        let (code, v) = self.api(
            "POST",
            "/admin/users",
            Some(token),
            Some(&json!({"username": name, "displayName": name, "password": password, "roles": ["USER"]})),
        )?;
        if code != 201 {
            return fail(1, format!("kullanıcı {name}: {code} {v}"));
        }
        Ok(v["id"].as_str().unwrap_or_default().to_owned())
    }

    pub fn enrollment_code(&self, token: &str, user_id: &str) -> R<String> {
        Ok(self.enrollment(token, user_id)?.0)
    }

    /// One-time code (edge TTL: default 15 min, here the maximum 1 h) and its expiry.
    pub fn enrollment(&self, token: &str, user_id: &str) -> R<(String, String)> {
        let (code, v) = self.api(
            "POST",
            "/admin/enrollments",
            Some(token),
            Some(&json!({"userId": user_id, "ttlSecs": 3600})),
        )?;
        if code != 201 {
            return fail(1, format!("kayıt kodu: {code} {v}"));
        }
        Ok((
            v["code"].as_str().unwrap_or_default().to_owned(),
            v["expiresAt"].as_str().unwrap_or_default().to_owned(),
        ))
    }

    /// F-01: approve only with the key fingerprint the device itself showed.
    pub fn approve(&self, token: &str, device_id: &str, device_fp: &str) -> R<()> {
        let (_, list) = self.api("GET", "/admin/devices", Some(token), None)?;
        let panel_fp = list
            .as_array()
            .and_then(|l| l.iter().find(|d| d["id"] == device_id))
            .and_then(|d| d["keyFingerprint"].as_str())
            .unwrap_or_default()
            .to_owned();
        if panel_fp != device_fp {
            return fail(1, format!("parmak izi uyuşmuyor: cihaz {device_fp}, panel {panel_fp}"));
        }
        let (code, v) = self.api(
            "PATCH",
            &format!("/admin/devices/{device_id}"),
            Some(token),
            Some(&json!({"action": "approve", "keyFingerprint": panel_fp})),
        )?;
        if code != 200 {
            return fail(1, format!("onay {code}: {v}"));
        }
        Ok(())
    }
}

/// Alive and not a zombie: our own children are reaped here (a killed but unreaped child would
/// otherwise still answer `kill(pid, 0)`).
pub fn alive(pid: u32) -> bool {
    let mut status = 0;
    match unsafe { libc::waitpid(pid as i32, &mut status, libc::WNOHANG) } {
        0 => true,
        r if r == pid as i32 => false,
        _ => unsafe { libc::kill(pid as i32, 0) == 0 },
    }
}

/// SIGTERM, wait up to `secs`, then report (never SIGKILL silently).
pub fn stop_pid(pid: u32, secs: u64) -> R<String> {
    if !alive(pid) {
        return Ok("çalışmıyordu".into());
    }
    unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if !alive(pid) {
            return Ok("SIGTERM ile durdu".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    Ok(format!("{secs} sn içinde durmadı; SIGKILL"))
}

fn secrets_path() -> PathBuf {
    dev_dir().join("secrets.json")
}

fn load_secrets() -> Value {
    read_json(&secrets_path()).unwrap_or_else(|| json!({}))
}

fn save_secrets(v: &Value) -> R<()> {
    write_private(&secrets_path(), serde_json::to_string_pretty(v).unwrap())
}

fn dev_edge(secrets: &Value) -> R<Edge> {
    let mut c = cargo();
    c.args(["build", "-q", "-p", "guide", "--bin", "guide-edge"]);
    run(c)?;
    Ok(Edge {
        bin: target_dir().join("debug/guide-edge"),
        base: dev_dir(),
        listen: LISTEN.into(),
        app_key: secrets["appKey"].as_str().unwrap_or_default().to_owned(),
        min_free_percent: std::env::var("GUIDE_DEV_MIN_FREE_PERCENT").unwrap_or_else(|_| "1".into()),
    })
}

fn read_password() -> R<String> {
    if std::io::stdin().is_terminal() {
        let ask = |q: &str| -> R<String> {
            eprint!("{q}: ");
            let _ = std::io::stderr().flush();
            let _ = Command::new("stty").arg("-echo").stdin(Stdio::inherit()).status();
            let mut s = String::new();
            let r = std::io::stdin().lock().read_line(&mut s);
            let _ = Command::new("stty").arg("echo").stdin(Stdio::inherit()).status();
            eprintln!();
            r.ctx("parola")?;
            Ok(s.trim_end_matches(['\r', '\n']).to_owned())
        };
        let a = ask("İlk yönetici parolası (en az 12 karakter)")?;
        let b = ask("Parola (tekrar)")?;
        if a != b {
            return fail(2, "parolalar eşleşmiyor");
        }
        Ok(a)
    } else {
        let mut s = String::new();
        std::io::stdin().lock().read_line(&mut s).ctx("stdin")?;
        Ok(s.trim_end_matches(['\r', '\n']).to_owned())
    }
}

fn pid_file() -> PathBuf {
    dev_dir().join("edge.pid")
}

fn running_pid() -> Option<u32> {
    let pid: u32 = std::fs::read_to_string(pid_file()).ok()?.trim().parse().ok()?;
    alive(pid).then_some(pid)
}

pub fn init() -> R<()> {
    need_tool("curl", "curl gerekli")?;
    std::fs::create_dir_all(dev_dir()).ctx(".guide-dev")?;
    let mut s = load_secrets();
    if s["appKey"].as_str().is_none() {
        s["appKey"] = json!(format!("base64:{}", random_b64(32)));
        save_secrets(&s)?;
    }
    let edge = dev_edge(&s)?;
    edge.pki_and_migrate()?;
    println!(
        "PKI: kök CA {} (çevrimdışı dizin), ara CA data/keys/issuing-ca.*, sunucu data/pki/server.crt",
        edge.ca_dir().display()
    );

    if s["adminPassword"].as_str().is_none() {
        let pw = read_password()?;
        if pw.chars().count() < 12 {
            return fail(2, "parola en az 12 karakter olmalı");
        }
        edge.exec(
            &[
                "admin:create",
                "--username",
                "admin",
                "--cert",
                &edge.admin_cert().display().to_string(),
            ],
            Some(&pw),
        )?;
        s["adminPassword"] = json!(pw);
        save_secrets(&s)?;
        println!("İlk yönetici oluşturuldu: admin (yönetici tarayıcı sertifikasına bağlı)");
    } else {
        println!("Yönetici zaten var; parola değiştirilmedi.");
    }

    let p12 = edge.base.join("admin/admin-browser.p12");
    if !p12.exists() && which("openssl").is_some() {
        if s["adminP12Password"].as_str().is_none() {
            s["adminP12Password"] = json!(random_hex(12));
            save_secrets(&s)?;
        }
        let mut c = Command::new("openssl");
        c.args(["pkcs12", "-export", "-name", "GUIDE admin-browser", "-in"])
            .arg(edge.admin_cert())
            .arg("-inkey")
            .arg(edge.admin_key())
            .arg("-certfile")
            .arg(edge.ca_cert())
            .arg("-out")
            .arg(&p12)
            .args(["-passout", "env:GUIDE_P12_PW"])
            .env("GUIDE_P12_PW", s["adminP12Password"].as_str().unwrap());
        run(c)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p12, std::fs::Permissions::from_mode(0o600)).ctx("chmod")?;
    }

    let missing: Vec<&str> = ["alice", "bob"]
        .into_iter()
        .filter(|u| s["users"][u]["code"].as_str().is_none())
        .collect();
    if !missing.is_empty() {
        let started = if running_pid().is_none() {
            let pid = edge.spawn_serve(&dev_dir().join("edge.log"))?;
            edge.wait_ready(pid, 60)?;
            Some(pid)
        } else {
            None
        };
        let r = (|| -> R<()> {
            let token = edge.login(s["adminPassword"].as_str().unwrap())?;
            for u in &missing {
                let pw = s["users"][u]["password"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| random_b64(18));
                let id = edge.create_user(&token, u, &pw)?;
                let (code, expires) = edge.enrollment(&token, &id)?;
                s["users"][u] = json!({"password": pw, "userId": id, "code": code, "codeExpiresAt": expires});
                save_secrets(&s)?;
                println!("Sentetik profil {u}: kullanıcı ve tek kullanımlık kayıt kodu üretildi");
            }
            Ok(())
        })();
        if let Some(pid) = started {
            stop_pid(pid, 30)?;
        }
        r?;
    } else {
        println!("alice/bob zaten var; kodlar ve parolalar değiştirilmedi.");
    }
    println!(
        "\nHazır. Sırlar: {} (0600; sürüm denetimine girmez)\n\
         1) cargo xtask dev:up                    → {} (panel: {}/admin/)\n\
         2) Yönetici tarayıcı sertifikası: {} (parola secrets.json adminP12Password) — içe aktarma: docs/admin/browser-certificate.md\n\
            Kurum CA'sı (tarayıcıda güvenilir yapın): {}\n\
         3) cargo xtask dev:desktop --profile alice   ve ayrı terminalde   --profile bob\n\
            Uygulamada edge adresi {} ve CA dosyası {}; kayıt kodu ve parola secrets.json içinde.\n\
         4) cargo xtask dev:down (veri silinmez)",
        secrets_path().display(),
        edge.url(),
        edge.url(),
        p12.display(),
        edge.ca_cert().display(),
        edge.url(),
        edge.ca_cert().display()
    );
    Ok(())
}

pub fn up() -> R<()> {
    let s = load_secrets();
    if s["appKey"].as_str().is_none() || !dev_dir().join("data/pki/server.crt").exists() {
        return fail(2, "önce: cargo xtask dev:init");
    }
    let edge = dev_edge(&s)?;
    if let Some(pid) = running_pid() {
        println!("edge zaten çalışıyor (pid {pid}) — {}", edge.url());
        return Ok(());
    }
    if std::net::TcpListener::bind(LISTEN).is_err() {
        return fail(1, format!("{LISTEN} dolu (başka bir süreç); `cargo xtask doctor`"));
    }
    edge.exec(&["migrate", "--force"], None)?;
    let pid = edge.spawn_serve(&dev_dir().join("edge.log"))?;
    write(&pid_file(), pid.to_string())?;
    edge.wait_ready(pid, 60)?;
    println!(
        "edge hazır: {} (pid {pid}, log .guide-dev/edge.log)\npanel: {}/admin/ (yönetici tarayıcı sertifikası gerekir)",
        edge.url(),
        edge.url()
    );
    Ok(())
}

pub fn down() -> R<()> {
    match running_pid() {
        Some(pid) => {
            let how = stop_pid(pid, 30)?;
            let _ = std::fs::remove_file(pid_file());
            println!("edge durdu (pid {pid}): {how}. Kalıcı veri .guide-dev/ altında duruyor.");
        }
        None => {
            let _ = std::fs::remove_file(pid_file());
            println!("çalışan dev edge yok.");
        }
    }
    Ok(())
}

pub fn desktop(args: &[String]) -> R<()> {
    let profile = match args {
        [flag, p] if flag == "--profile" => p.clone(),
        [p] if p.starts_with("--profile=") => p["--profile=".len()..].to_owned(),
        _ => return fail(2, "kullanım: cargo xtask dev:desktop --profile <ad>"),
    };
    let s = load_secrets();
    let profiles = dev_dir().join("profiles");
    std::fs::create_dir_all(&profiles).ctx("profiles")?;
    if running_pid().is_none() {
        eprintln!("UYARI: dev edge çalışmıyor; önce `cargo xtask dev:up`");
    }
    if let Some(code) = s["users"][&profile]["code"].as_str() {
        let exp = s["users"][&profile]["codeExpiresAt"].as_str().unwrap_or("?");
        println!(
            "profil {profile}: edge https://{LISTEN}, CA {}, kullanıcı {profile}, kayıt kodu {code} (geçerlilik sonu {exp}; dolduysa `cargo xtask dev:code --profile {profile}`; parola: .guide-dev/secrets.json)",
            dev_dir().join("data/pki/ca.crt").display()
        );
    }
    let mut c = cargo();
    c.args(["run", "-q", "-p", "guide-desktop", "--", "--profile", &profile])
        .env("GUIDE_PROFILE_DIR", &profiles);
    run(c)
}

/// Kayıt kodları tek kullanımlık ve en çok 1 saat geçerlidir: yeni kod üretir (parolayı değiştirmez).
pub fn code(args: &[String]) -> R<()> {
    let profile = match args {
        [flag, p] if flag == "--profile" => p.clone(),
        _ => return fail(2, "kullanım: cargo xtask dev:code --profile <ad>"),
    };
    let mut s = load_secrets();
    let Some(user_id) = s["users"][&profile]["userId"].as_str().map(str::to_owned) else {
        return fail(2, format!("{profile} dev:init ile oluşturulmadı"));
    };
    if running_pid().is_none() {
        return fail(2, "önce: cargo xtask dev:up");
    }
    let edge = dev_edge(&s)?;
    let token = edge.login(s["adminPassword"].as_str().unwrap_or_default())?;
    let (code, expires) = edge.enrollment(&token, &user_id)?;
    s["users"][&profile]["code"] = json!(code);
    s["users"][&profile]["codeExpiresAt"] = json!(expires);
    save_secrets(&s)?;
    println!("{profile}: yeni kayıt kodu {code} (geçerlilik sonu {expires})");
    Ok(())
}
