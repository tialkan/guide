//! The real `guide-edge` binary as a child process: setup commands, serve, stop, restart.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::util::{free_port, random_secret, sha256_file};
use crate::{Ctx, R, workspace_root};

pub struct Edge {
    pub bin: PathBuf,
    pub bin_sha256: String,
    pub root: PathBuf,
    pub port: u16,
    app_key: String,
    pub admin_password: String,
    /// APP_BASE_PATH given to `serve` (None = empty run directory as base).
    pub base_path: Option<PathBuf>,
    child: Option<Child>,
    pub events: Vec<String>,
    /// Where edge.log and the process event list are copied before the disk image goes away.
    pub evidence_dir: Option<PathBuf>,
    /// Extra environment for every edge invocation (e.g. GUIDE_TEST_CLOCK for T07).
    pub extra_env: Vec<(String, String)>,
    /// Extra `serve` arguments (e.g. `--no-cleanup`).
    pub serve_args: Vec<String>,
}

/// Scratch target directory for the `test-clock` edge (never the default target, so the other
/// cases never run against a binary with the clock hook). Override: GUIDE_A8_TESTCLOCK_TARGET.
pub fn test_clock_target() -> PathBuf {
    std::env::var_os("GUIDE_A8_TESTCLOCK_TARGET")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("guide-a8-target-testclock"))
}

/// Build the `test-clock` edge into [`test_clock_target`]. Refuses below 5 GB free.
pub fn edge_binary_test_clock() -> R<PathBuf> {
    let target = test_clock_target();
    std::fs::create_dir_all(&target).ctx("target-testclock")?;
    let free = crate::disk::free_bytes(&target)?;
    if free < 5 * 1024 * 1024 * 1024 {
        return Err(format!(
            "test-clock derlemesi için boş alan yetersiz: {} MB < 5 GB",
            free / (1024 * 1024)
        ));
    }
    let root = workspace_root();
    let st = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args([
            "build",
            "--locked",
            "-q",
            "-p",
            "guide",
            "--bin",
            "guide-edge",
            "--features",
            "test-clock",
        ])
        .env("CARGO_TARGET_DIR", &target)
        .current_dir(&root)
        .status()
        .ctx("cargo build guide-edge --features test-clock")?;
    if !st.success() {
        return Err(format!("test-clock guide-edge derlenemedi: {st}"));
    }
    let p = target.join("debug/guide-edge");
    if p.exists() {
        Ok(p)
    } else {
        Err(format!("{} yok", p.display()))
    }
}

/// Build (incremental, dev profile) and locate the edge binary.
pub fn edge_binary() -> R<PathBuf> {
    let root = workspace_root();
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["build", "--locked", "-q", "-p", "guide", "--bin", "guide-edge"])
        // An inherited target directory would leave a stale binary at the path used below.
        .env("CARGO_TARGET_DIR", root.join("target"))
        .current_dir(&root)
        .output()
        .ctx("cargo build guide-edge")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let tail: Vec<&str> = err.lines().rev().take(15).collect();
        return Err(format!(
            "guide-edge derlenemedi: {} — {}",
            out.status,
            tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
        ));
    }
    let p = root.join("target/debug/guide-edge");
    if p.exists() {
        Ok(p)
    } else {
        Err("target/debug/guide-edge yok".into())
    }
}

impl Edge {
    pub fn new(root: &Path) -> R<Self> {
        Self::with_binary(root, edge_binary()?)
    }

    pub fn with_binary(root: &Path, bin: PathBuf) -> R<Self> {
        std::fs::create_dir_all(root.join("run")).ctx("run dir")?;
        use base64::Engine;
        let mut k = [0u8; 32];
        std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").ctx("urandom")?, &mut k).ctx("urandom")?;
        Ok(Self {
            bin_sha256: sha256_file(&bin)?,
            bin,
            root: root.to_path_buf(),
            port: free_port()?,
            app_key: format!("base64:{}", base64::engine::general_purpose::STANDARD.encode(k)),
            admin_password: random_secret(),
            base_path: Some(workspace_root()),
            child: None,
            events: vec![],
            evidence_dir: None,
            extra_env: vec![],
            serve_args: vec![],
        })
    }

    pub fn url(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }
    pub fn db(&self) -> PathBuf {
        self.root.join("db.sqlite")
    }
    pub fn data(&self) -> PathBuf {
        self.root.join("data")
    }
    pub fn ca_dir(&self) -> PathBuf {
        self.root.join("ca")
    }
    pub fn ca_cert(&self) -> PathBuf {
        self.ca_dir().join("ca.crt")
    }
    pub fn admin_cert(&self) -> PathBuf {
        self.root.join("admin.crt")
    }
    pub fn admin_key(&self) -> PathBuf {
        self.root.join("admin.key")
    }
    pub fn log(&self) -> PathBuf {
        self.root.join("edge.log")
    }
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }

    /// Explicit environment only (no inherited secrets, no .env from the repo).
    fn cmd(&self, base: Option<&Path>) -> Command {
        let mut c = Command::new(&self.bin);
        c.env_clear()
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
                    self.db().display()
                ),
            )
            .env("GUIDE_DATA_DIR", self.data())
            .env("GUIDE_LISTEN", format!("127.0.0.1:{}", self.port))
            .current_dir(self.root.join("run"));
        if let Some(b) = base {
            c.env("APP_BASE_PATH", b);
        }
        for (k, v) in &self.extra_env {
            c.env(k, v);
        }
        c
    }

    fn log_file(&self) -> R<std::fs::File> {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log())
            .ctx("edge.log")
    }

    /// Run a one-shot edge command; returns (exit code, combined output).
    pub fn command(&mut self, args: &[&str], stdin: Option<&str>) -> R<(i32, String)> {
        let mut c = self.cmd(None);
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
        let out = ch.wait_with_output().ctx("bekle")?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let code = out.status.code().unwrap_or(-1);
        let _ = writeln!(self.log_file()?, "$ guide-edge {} -> {code}\n{text}", args.join(" "));
        self.events.push(format!("guide-edge {} -> {code}", args.join(" ")));
        Ok((code, text))
    }

    pub fn ok(&mut self, args: &[&str], stdin: Option<&str>) -> R<String> {
        let (code, out) = self.command(args, stdin)?;
        if code != 0 {
            return Err(format!("guide-edge {} çıkış {code}: {out}", args.join(" ")));
        }
        Ok(out)
    }

    /// migrate ×2, `pki:init --root`, `pki:issue-intermediate` (ADR 0005 issuing CA; default
    /// location `<data>/keys/issuing-ca.*` outside production), admin browser cert,
    /// admin:create (password via stdin).
    pub fn setup(&mut self) -> R<(String, String)> {
        let m1 = self.ok(&["migrate", "--force"], None)?;
        let m2 = self.ok(&["migrate", "--force"], None)?;
        let ca = self.ca_dir().display().to_string();
        self.ok(&["pki:init", "--ca-dir", &ca, "--root"], None)?;
        self.ok(&["pki:issue-intermediate", "--ca-dir", &ca, "--days", "120"], None)?;
        let ac = self.admin_cert().display().to_string();
        self.ok(
            &[
                "pki:issue-device",
                "--label",
                "admin-browser",
                "--out",
                &ac,
                "--ca-dir",
                &ca,
                "--allow-ca-host-key",
            ],
            None,
        )?;
        let pw = self.admin_password.clone();
        self.ok(&["admin:create", "--username", "admin", "--cert", &ac], Some(&pw))?;
        Ok((m1, m2))
    }

    /// Sign a device CSR with the lab CA (`pki:issue-device --csr`).
    pub fn sign_csr(&mut self, csr: &Path, label: &str, out: &Path) -> R<()> {
        let (c, o, ca) = (
            csr.display().to_string(),
            out.display().to_string(),
            self.ca_dir().display().to_string(),
        );
        self.ok(
            &[
                "pki:issue-device",
                "--csr",
                &c,
                "--label",
                label,
                "--out",
                &o,
                "--ca-dir",
                &ca,
            ],
            None,
        )
        .map(|_| ())
    }

    pub async fn start(&mut self) -> R<()> {
        if self.child.is_some() {
            return Err("edge zaten çalışıyor".into());
        }
        let mut c = self.cmd(self.base_path.clone().as_deref());
        c.arg("serve")
            .args(&self.serve_args)
            .stdin(Stdio::null())
            .stdout(self.log_file()?)
            .stderr(self.log_file()?);
        let ch = c.spawn().ctx("serve")?;
        self.events
            .push(format!("serve başladı pid={} port={}", ch.id(), self.port));
        self.child = Some(ch);
        self.wait_ready().await
    }

    pub async fn wait_ready(&mut self) -> R<()> {
        let ca = std::fs::read(self.ca_cert()).ctx("ca")?;
        let cfg = guide_client::tls::client_config(&ca, None).map_err(|e| e.to_string())?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured((*cfg).clone())
            .no_proxy()
            .build()
            .ctx("http")?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut last = String::new();
        loop {
            if let Some(ch) = self.child.as_mut()
                && let Ok(Some(st)) = ch.try_wait()
            {
                self.child = None;
                return Err(format!("serve erken çıktı: {st}"));
            }
            if let Ok(r) = http.get(format!("{}/api/v1/health/ready", self.url())).send().await {
                let st = r.status().as_u16();
                if st == 200 {
                    return Ok(());
                }
                last = format!("{st} {}", r.text().await.unwrap_or_default());
                // `serve --no-cleanup` is "not ready" by design (the 503 body is generic), so
                // liveness is the start signal there; T07 checks the 503 itself.
                if self.serve_args.iter().any(|a| a == "--no-cleanup")
                    && let Ok(l) = http.get(format!("{}/api/v1/health/live", self.url())).send().await
                    && l.status().as_u16() == 200
                {
                    return Ok(());
                }
            }
            if Instant::now() > deadline {
                return Err(format!("edge 30 sn içinde hazır olmadı (son yanıt: {last})"));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// SIGINT (what `serve` handles), wait up to 10 s, SIGKILL as last resort; recorded.
    pub fn stop(&mut self) -> R<String> {
        let Some(mut ch) = self.child.take() else {
            return Ok("çalışmıyordu".into());
        };
        unsafe { libc::kill(ch.id() as i32, libc::SIGINT) };
        let deadline = Instant::now() + Duration::from_secs(10);
        let how = loop {
            if let Ok(Some(st)) = ch.try_wait() {
                break format!("SIGINT ile durdu ({st})");
            }
            if Instant::now() > deadline {
                let _ = ch.kill();
                let _ = ch.wait();
                break "SIGINT'e 10 sn yanıt yok, SIGKILL".to_string();
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        self.events.push(format!("serve durdu: {how}"));
        Ok(how)
    }

    /// SIGKILL without warning (T12 service interruption).
    pub fn kill9(&mut self) -> R<()> {
        let Some(mut ch) = self.child.take() else {
            return Err("çalışmıyordu".into());
        };
        unsafe { libc::kill(ch.id() as i32, libc::SIGKILL) };
        let st = ch.wait().ctx("bekle")?;
        self.events.push(format!("serve SIGKILL ile öldürüldü ({st})"));
        Ok(())
    }

    /// Run a one-shot command with environment overrides (e.g. DATABASE_URL of an isolated copy).
    pub fn command_env(&mut self, args: &[&str], env: &[(&str, String)]) -> R<(i32, String)> {
        let mut c = self.cmd(None);
        for (k, v) in env {
            c.env(k, v);
        }
        let out = c.args(args).stdin(Stdio::null()).output().ctx("guide-edge")?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let code = out.status.code().unwrap_or(-1);
        let _ = writeln!(
            self.log_file()?,
            "$ (env {:?}) guide-edge {} -> {code}\n{text}",
            env.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            args.join(" ")
        );
        self.events
            .push(format!("guide-edge {} (ortam değiştirilmiş) -> {code}", args.join(" ")));
        Ok((code, text))
    }

    /// T12 local rehearsal of a node move: the same node identity (APP_KEY, admin) on a new
    /// root and port. The caller moves db + data + ca while this edge is stopped.
    pub fn relocated(&self, root: &Path) -> R<Self> {
        std::fs::create_dir_all(root.join("run")).ctx("run dir")?;
        Ok(Self {
            bin: self.bin.clone(),
            bin_sha256: self.bin_sha256.clone(),
            root: root.to_path_buf(),
            port: free_port()?,
            app_key: self.app_key.clone(),
            admin_password: self.admin_password.clone(),
            base_path: self.base_path.clone(),
            child: None,
            events: vec![],
            evidence_dir: None,
            extra_env: self.extra_env.clone(),
            serve_args: self.serve_args.clone(),
        })
    }

    pub async fn restart(&mut self) -> R<String> {
        let how = self.stop()?;
        self.start().await?;
        Ok(how)
    }

    /// Network sockets of the serve process (`lsof`), for the "no external traffic" observation.
    pub fn sockets(&self) -> Vec<String> {
        let Some(pid) = self.pid() else { return vec![] };
        let out = Command::new("/usr/sbin/lsof")
            .args(["-nP", "-a", "-p", &pid.to_string(), "-i"])
            .output();
        out.map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .skip(1)
                .map(|l| l.split_whitespace().skip(7).collect::<Vec<_>>().join(" "))
                .collect()
        })
        .unwrap_or_default()
    }
}

impl Drop for Edge {
    fn drop(&mut self) {
        let _ = self.stop();
        if let Some(d) = &self.evidence_dir {
            let _ = std::fs::copy(self.log(), d.join("edge.log"));
            let _ = std::fs::write(d.join("edge-events.txt"), self.events.join("\n"));
        }
    }
}

/// True if every socket endpoint is loopback.
/// G01: every endpoint stays inside the institution: loopback, RFC 1918, link-local, ULA
/// (fc00::/7) or a wildcard bind. A public address anywhere in a socket line fails.
pub fn only_internal(sockets: &[String]) -> bool {
    sockets.iter().all(|s| {
        s.split([' ', '>', '-'])
            .filter(|p| p.contains(':'))
            .all(endpoint_is_internal)
    })
}

pub fn endpoint_is_internal(ep: &str) -> bool {
    use std::net::IpAddr;
    let host = match ep.rsplit_once(':') {
        Some((h, _port)) => h.trim_start_matches('[').trim_end_matches(']'),
        None => return false,
    };
    if host == "*" || host == "localhost" {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified(),
        Ok(IpAddr::V6(v6)) => {
            let first = v6.segments()[0];
            v6.is_loopback() || v6.is_unspecified() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

pub fn only_loopback(sockets: &[String]) -> bool {
    sockets.iter().all(|s| {
        s.split([' ', '>', '-'])
            .filter(|p| p.contains(':'))
            .all(|ep| ep.starts_with("127.0.0.1:") || ep.starts_with("[::1]:") || ep.starts_with("localhost:"))
    })
}

#[cfg(test)]
mod internal_tests {
    use super::endpoint_is_internal as i;

    #[test]
    fn classifies_institution_internal_endpoints() {
        for ok in [
            "127.0.0.1:8443",
            "[::1]:1",
            "192.168.7.42:51802",
            "10.20.0.5:443",
            "172.16.0.1:1",
            "[fd7a:115c:a1e0::1]:49888",
            "[fe80::1]:5",
            "169.254.1.1:5",
            "*:5353",
            "localhost:8443",
        ] {
            assert!(i(ok), "{ok}");
        }
        for bad in [
            "8.8.8.8:53",
            "1.1.1.1:443",
            "[2001:4860:4860::8888]:53",
            "172.32.0.1:1",
            "stun.l.google.com:19302",
        ] {
            assert!(!i(bad), "{bad}");
        }
    }
}
