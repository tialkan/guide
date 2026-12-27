//! GUIDE saha sürücüsü (`field`): gerçek, uzak bir edge'e (ör. Raspberry Pi 5) karşı
//! guide-client kütüphanesiyle istemci profilleri sürer. Edge'i kendisi BAŞLATMAZ.
//!
//! Uzak edge bağlantısı: `--edge URL --ca ca.crt` (+ yönetim işlemleri için
//! `--admin-cert --admin-key --admin-password-file`). Parola dosyası yalnız okunur, hiçbir
//! zaman yazdırılmaz. İstemci sırları test `FileKeyStore` deposundadır (yalnız test).
//!
//! Alt komutlar:
//!   admin-get PATH | admin-patch-settings JSON | admin-user NAME --password-out F
//!   approve --device ID --fingerprint FP
//!   enroll --clients D --profile P --user U --code C --password-file F   (cihaz tarafı, CSR)
//!   setup --clients D --users a,b,c                                     (yönetici + cihaz, tek süreç)
//!   agent send|receive|watch|reject|status --clients D --profile P [--p2p] ...
//!   bench ... | summarize --run D | soak-memory --run D   (bkz. bench.rs)
//!   evidence ...  (bkz. evidence.rs)
//!   t17 ...    (bkz. t17.rs)

#[path = "../../system/src/keystore.rs"]
mod keystore;

mod bench;
mod evidence;
mod t17;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use guide_client::{Guide, KeyStore, Profile, Progress, TrustDecision};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};

pub type R<T> = Result<T, String>;
pub const TRUST: TrustDecision = TrustDecision {
    accept_new: true,
    accept_changed: false,
};

pub trait Ctx<T> {
    fn ctx(self, what: &str) -> R<T>;
}
impl<T, E: std::fmt::Display> Ctx<T> for Result<T, E> {
    fn ctx(self, what: &str) -> R<T> {
        self.map_err(|e| format!("{what}: {e}"))
    }
}

pub fn arg(args: &[String], name: &str) -> R<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
        .ok_or_else(|| format!("{name} eksik"))
}
pub fn opt(args: &[String], name: &str) -> Option<String> {
    arg(args, name).ok()
}
pub fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}
pub fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

pub fn random_secret() -> String {
    let mut b = [0u8; 24];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").expect("urandom"), &mut b).expect("urandom");
    hex::encode(b)
}

pub fn sha256_file(p: &Path) -> R<String> {
    use sha2::{Digest, Sha256};
    let mut f = std::fs::File::open(p).ctx("sha256 aç")?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = std::io::Read::read(&mut f, &mut buf).ctx("sha256 oku")?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Deterministic synthetic bytes (same scheme as tests/system util::write_synthetic).
pub fn write_synthetic(p: &Path, seed: u64, size: u64) -> R<()> {
    use sha2::{Digest, Sha256};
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
    Ok(())
}

// ------------------------------------------------------------------ remote edge + admin

#[derive(Clone)]
pub struct Remote {
    pub url: String,
    pub ca: PathBuf,
    pub admin_cert: Option<PathBuf>,
    pub admin_key: Option<PathBuf>,
    pub admin_password_file: Option<PathBuf>,
}

impl Remote {
    pub fn from_args(args: &[String]) -> R<Self> {
        Ok(Self {
            url: arg(args, "--edge")?.trim_end_matches('/').to_owned(),
            ca: PathBuf::from(arg(args, "--ca")?),
            admin_cert: opt(args, "--admin-cert").map(PathBuf::from),
            admin_key: opt(args, "--admin-key").map(PathBuf::from),
            admin_password_file: opt(args, "--admin-password-file").map(PathBuf::from),
        })
    }
}

pub struct Admin {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Admin {
    pub async fn login(r: &Remote) -> R<Self> {
        let ca = std::fs::read(&r.ca).ctx("ca")?;
        let roots = guide_client::tls::load_ca(&ca).map_err(|e| e.to_string())?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let b = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .ctx("tls")?
            .with_root_certificates(roots);
        let cert = r.admin_cert.as_ref().ok_or("--admin-cert eksik")?;
        let key = r.admin_key.as_ref().ok_or("--admin-key eksik")?;
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
            .ctx("admin cert")?
            .collect::<Result<_, _>>()
            .ctx("admin cert")?;
        let key = PrivateKeyDer::from_pem_file(key).ctx("admin key")?;
        let cfg = b.with_client_auth_cert(chain, key).ctx("admin tls")?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(cfg)
            .https_only(true)
            .no_proxy()
            .build()
            .ctx("http")?;
        let base = format!("{}/api/v1", r.url);
        let pw_file = r.admin_password_file.as_ref().ok_or("--admin-password-file eksik")?;
        // Read once, trimmed; never printed. One login attempt only (login_failures lockout).
        let pw = guide_crypto::zeroize::Zeroizing::new(
            std::fs::read_to_string(pw_file)
                .ctx("parola dosyası")?
                .trim_end_matches(['\n', '\r'])
                .to_owned(),
        );
        let resp = http
            .post(format!("{base}/auth/login"))
            .json(&json!({"username": "admin", "password": pw.as_str()}))
            .send()
            .await
            .ctx("admin login")?;
        let st = resp.status().as_u16();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if st != 200 {
            return Err(format!(
                "admin login {st}: {}",
                v.get("error").cloned().unwrap_or(Value::Null)
            ));
        }
        let token = v["accessToken"].as_str().ok_or("accessToken yok")?.to_owned();
        Ok(Self { http, base, token })
    }

    pub async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> R<(u16, Value)> {
        let mut rb = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(&self.token);
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let r = rb.send().await.ctx(path)?;
        let st = r.status().as_u16();
        Ok((st, r.json().await.unwrap_or(Value::Null)))
    }

    pub async fn expect(&self, method: reqwest::Method, path: &str, body: Option<Value>, want: u16) -> R<Value> {
        let (st, v) = self.call(method, path, body).await?;
        if st != want {
            return Err(format!("{path}: beklenen {want}, gelen {st} {v}"));
        }
        Ok(v)
    }

    pub async fn create_user(&self, username: &str, password: &str) -> R<String> {
        let v = self
            .expect(
                reqwest::Method::POST,
                "/admin/users",
                Some(json!({"username": username, "displayName": username, "password": password, "roles": ["USER"]})),
                201,
            )
            .await?;
        v["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "kullanıcı id yok".into())
    }

    pub async fn enrollment_code(&self, user_id: &str) -> R<String> {
        let v = self
            .expect(
                reqwest::Method::POST,
                "/admin/enrollments",
                Some(json!({"userId": user_id})),
                201,
            )
            .await?;
        v["code"].as_str().map(str::to_owned).ok_or_else(|| "kod yok".into())
    }

    pub async fn device_fingerprint(&self, device_id: &str) -> R<String> {
        let devices = self.expect(reqwest::Method::GET, "/admin/devices", None, 200).await?;
        devices
            .as_array()
            .and_then(|l| l.iter().find(|d| d["id"] == device_id))
            .and_then(|d| d["keyFingerprint"].as_str())
            .map(str::to_owned)
            .ok_or_else(|| format!("cihaz listesinde {device_id} parmak izi yok"))
    }

    /// The administrator compares the fingerprint the device shows with the panel list, then
    /// approves with that fingerprint (F-01).
    pub async fn approve_compared(&self, device_id: &str, shown: &str) -> R<String> {
        let listed = self.device_fingerprint(device_id).await?;
        if listed != shown {
            return Err(format!("cihaz ekranı izi {shown} ≠ panel izi {listed}"));
        }
        let body = json!({"action": "approve", "keyFingerprint": listed});
        self.expect(
            reqwest::Method::PATCH,
            &format!("/admin/devices/{device_id}"),
            Some(body),
            200,
        )
        .await?;
        Ok(listed)
    }
}

// ------------------------------------------------------------------ client profiles

pub fn store_for(clients: &Path, name: &str) -> R<Arc<dyn KeyStore>> {
    Ok(Arc::new(
        keystore::FileKeyStore::new(clients.join("keystores").join(name)).ctx("keystore")?,
    ))
}

pub async fn open(clients: &Path, name: &str) -> R<Guide> {
    let p = Profile::open_in(clients, name).map_err(|e| e.to_string())?;
    Guide::open(p, store_for(clients, name)?)
        .await
        .map_err(|e| e.to_string())
}

/// Device side of CSR enrollment. `approve` is called with (deviceId, fingerprint shown on the
/// device); it either approves in-process (setup) or prints a line for the remote admin.
#[allow(clippy::too_many_arguments)]
pub async fn enroll_device<F, Fut>(
    r: &Remote,
    clients: &Path,
    profile: &str,
    user: &str,
    code: &str,
    password: &str,
    approve: F,
    steps: &mut Vec<String>,
) -> R<Value>
where
    F: FnOnce(String, String) -> Fut,
    Fut: std::future::Future<Output = R<()>>,
{
    let p = Profile::open_in(clients, profile).map_err(|e| e.to_string())?;
    Guide::init(&p, &r.url, &r.ca).map_err(|e| e.to_string())?;
    let mut g = Guide::open(p, store_for(clients, profile)?)
        .await
        .map_err(|e| e.to_string())?;
    let host = std::process::Command::new("hostname")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    let er = g
        .enroll_csr(code, user, password, &format!("{profile}@{host}"))
        .await
        .ctx("enroll (CSR)")?;
    let device = er.device_id.clone();
    steps.push(format!("{user}: CSR kaydı durum={} cihaz={device}", er.status));
    match g.login(user, password).await {
        Err(e) => steps.push(format!("{user}: onay öncesi giriş reddedildi ({})", e.code())),
        Ok(_) => return Err(format!("{user}: onay beklemedeki cihazla giriş KABUL edildi")),
    }
    let shown = g.device_fingerprint().map_err(|e| e.to_string())?;
    steps.push(format!(
        "{user}: cihaz ekranı parmak izi {}",
        guide_client::group_fingerprint(&shown)
    ));
    approve(device.clone(), shown.clone()).await?;
    let st = g
        .wait_enrollment(Duration::from_secs(2), Duration::from_secs(900))
        .await
        .ctx("yoklama")?;
    if st != guide_contracts::EnrollmentState::Approved {
        return Err(format!("{user}: yoklama {st:?}"));
    }
    let me = g.login(user, password).await.ctx("login")?;
    if me.device_id.map(|d| d.to_string()) != Some(device.clone()) {
        return Err(format!("{user}: /me cihaz kimliği uyuşmuyor"));
    }
    steps.push(format!(
        "{user}: APPROVED, sertifika kuruldu, giriş yaptı (/me cihaz={device})"
    ));
    Ok(json!({"user": user, "profile": profile, "deviceId": device, "fingerprint": shown}))
}

fn out(v: Value) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "RESULT {v}");
    let _ = o.flush();
}
fn line(s: &str) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{s}");
    let _ = o.flush();
}

async fn run(args: &[String]) -> R<()> {
    let cmd = args.first().cloned().unwrap_or_default();
    let rest = &args[1.min(args.len())..];
    match cmd.as_str() {
        "admin-get" => {
            let r = Remote::from_args(rest)?;
            let a = Admin::login(&r).await?;
            let path = rest.first().ok_or("yol eksik")?;
            out(a.expect(reqwest::Method::GET, path, None, 200).await?);
        }
        "admin-patch-settings" => {
            let r = Remote::from_args(rest)?;
            let a = Admin::login(&r).await?;
            let mut patch: Value = serde_json::from_str(rest.first().ok_or("JSON eksik")?).ctx("JSON")?;
            let cur = a.expect(reqwest::Method::GET, "/admin/settings", None, 200).await?;
            patch["expectedVersion"] = cur["version"].clone();
            out(
                json!({"before": cur, "after": a.expect(reqwest::Method::PATCH, "/admin/settings", Some(patch), 200).await?}),
            );
        }
        "admin-user" => {
            // Creates a user with a random password written 0600 to --password-out, plus one code.
            let r = Remote::from_args(rest)?;
            let a = Admin::login(&r).await?;
            let name = arg(rest, "--name")?;
            let pw_out = PathBuf::from(arg(rest, "--password-out")?);
            let pw = random_secret();
            write_private(&pw_out, &pw)?;
            let id = a.create_user(&name, &pw).await?;
            let code = a.enrollment_code(&id).await?;
            out(json!({"userId": id, "code": code}));
        }
        "admin-reactivate" => {
            // Re-enable an existing test user with a fresh random password (0600 file) + one enrollment code.
            let r = Remote::from_args(rest)?;
            let a = Admin::login(&r).await?;
            let name = arg(rest, "--name")?;
            let users = a.expect(reqwest::Method::GET, "/admin/users", None, 200).await?;
            let id = users
                .as_array()
                .into_iter()
                .flatten()
                .find(|u| u["username"] == name.as_str())
                .and_then(|u| u["id"].as_str())
                .ok_or("kullanıcı yok")?
                .to_owned();
            let pw = random_secret();
            write_private(Path::new(&arg(rest, "--password-out")?), &pw)?;
            a.expect(
                reqwest::Method::PATCH,
                &format!("/admin/users/{id}"),
                Some(json!({"status": "ACTIVE", "password": pw})),
                200,
            )
            .await?;
            let code = a.enrollment_code(&id).await?;
            out(json!({"userId": id, "code": code}));
        }
        "admin-disable" => {
            // Test cleanup: DISABLED status for the named users (one admin login).
            let r = Remote::from_args(rest)?;
            let a = Admin::login(&r).await?;
            let names: Vec<String> = arg(rest, "--users")?.split(',').map(str::to_owned).collect();
            let users = a.expect(reqwest::Method::GET, "/admin/users", None, 200).await?;
            let mut done = vec![];
            for u in users
                .as_array()
                .into_iter()
                .flatten()
                .filter(|u| u["username"].as_str().is_some_and(|n| names.iter().any(|x| x == n)))
            {
                let id = u["id"].as_str().unwrap_or_default();
                let (st, _) = a
                    .call(
                        reqwest::Method::PATCH,
                        &format!("/admin/users/{id}"),
                        Some(json!({"status": "DISABLED"})),
                    )
                    .await?;
                done.push(json!({"user": u["username"], "status": st}));
            }
            out(json!(done));
        }
        "approve" => {
            let r = Remote::from_args(rest)?;
            let a = Admin::login(&r).await?;
            let fp = a
                .approve_compared(&arg(rest, "--device")?, &arg(rest, "--fingerprint")?)
                .await?;
            out(json!({"approved": arg(rest, "--device")?, "fingerprint": fp}));
        }
        "enroll" => {
            let r = Remote::from_args(rest)?;
            let clients = PathBuf::from(arg(rest, "--clients")?);
            let pw = std::fs::read_to_string(arg(rest, "--password-file")?)
                .ctx("parola")?
                .trim()
                .to_owned();
            let mut steps = vec![];
            let v = enroll_device(
                &r,
                &clients,
                &arg(rest, "--profile")?,
                &arg(rest, "--user")?,
                &arg(rest, "--code")?,
                &pw,
                |dev, fp| async move {
                    line(&format!("PENDING {dev} {fp}"));
                    Ok(())
                },
                &mut steps,
            )
            .await?;
            for s in steps {
                line(&format!("STEP {s}"));
            }
            out(v);
        }
        "setup" => {
            let r = Remote::from_args(rest)?;
            let a = Admin::login(&r).await?;
            let clients = PathBuf::from(arg(rest, "--clients")?);
            let mut res = vec![];
            for u in arg(rest, "--users")?.split(',').filter(|s| !s.is_empty()) {
                if Profile::open_in(&clients, u)
                    .map(|p| p.cert_path().exists())
                    .unwrap_or(false)
                {
                    line(&format!("STEP {u}: profil zaten kayıtlı, atlandı"));
                    continue;
                }
                let pw = random_secret();
                let id = a.create_user(u, &pw).await?;
                let code = a.enrollment_code(&id).await?;
                let mut steps = vec![];
                // The edge rate-limits enrollment (429): wait and retry the same code; never relaxed.
                let mut tries = 0;
                let v = loop {
                    let r2 = enroll_device(
                        &r,
                        &clients,
                        u,
                        u,
                        &code,
                        &pw,
                        |dev, fp| {
                            let a = &a;
                            async move { a.approve_compared(&dev, &fp).await.map(|_| ()) }
                        },
                        &mut steps,
                    )
                    .await;
                    match r2 {
                        Err(e) if e.contains("429") && tries < 20 => {
                            tries += 1;
                            line(&format!("STEP {u}: 429 rate_limited, 30 sn bekleniyor ({tries})"));
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                        other => break other?,
                    }
                };
                for s in steps {
                    line(&format!("STEP {s}"));
                }
                res.push(v);
            }
            out(json!(res));
        }
        "agent" => agent(rest).await?,
        "bench" => bench::run(rest).await?,
        "summarize" => bench::summarize_recorded(rest)?,
        "soak-memory" => bench::soak_memory(rest)?,
        "evidence" => evidence::run(rest)?,
        "t17" => t17::run(rest).await?,
        _ => return Err(format!("bilinmeyen komut {cmd:?}")),
    }
    Ok(())
}

pub fn write_private(p: &Path, s: &str) -> R<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(p)
        .ctx("gizli dosya")?;
    f.write_all(s.as_bytes()).ctx("gizli dosya")
}

/// Separate-process client. `--p2p` enables the built-in WebRTC path with the PRODUCTION
/// defaults (no loopback); the edge policy (`/me`) narrows candidates.
async fn agent(args: &[String]) -> R<()> {
    let op = args.first().cloned().unwrap_or_default();
    let clients = PathBuf::from(arg(args, "--clients")?);
    let profile = arg(args, "--profile")?;
    if op == "login" {
        // Fresh session from a 0600 password file (never printed); used by the soak after the absolute refresh limit.
        let pw = guide_crypto::zeroize::Zeroizing::new(
            std::fs::read_to_string(arg(args, "--password-file")?)
                .ctx("parola dosyası")?
                .trim()
                .to_owned(),
        );
        let mut g = open(&clients, &profile).await?;
        let me = g.login(&arg(args, "--user")?, &pw).await.ctx("login")?;
        out(json!({"login": "ok", "deviceId": me.device_id}));
        return Ok(());
    }
    let g = open(&clients, &profile).await?.with_progress(Arc::new(|p: &Progress| {
        line(&format!("PROGRESS {} {p:?}", now_ms()));
    }));
    let g = if flag(args, "--p2p") {
        g.with_p2p(guide_client::p2p::P2pConfig::default())
    } else {
        g
    };
    match op.as_str() {
        "send" => {
            let to = g.resolve_recipient(&arg(args, "--to")?).await.ctx("alıcı")?;
            let v = g
                .send_file(&to, TRUST, Path::new(&arg(args, "--file")?))
                .await
                .ctx("send")?;
            out(
                json!({"transferId": v.transfer_id, "state": v.state.as_str(), "route": format!("{:?}", v.route), "pid": std::process::id()}),
            );
        }
        "receive" => {
            let id = arg(args, "--id")?.parse().ctx("id")?;
            let o = g.receive(id, Path::new(&arg(args, "--dest")?)).await.ctx("receive")?;
            out(
                json!({"transferId": o.transfer_id, "path": o.path, "receiptSent": o.receipt_sent, "status": o.status}),
            );
        }
        "reject" => {
            let id = arg(args, "--id")?.parse().ctx("id")?;
            let v = g.reject(id).await.ctx("reject")?;
            out(json!({"transferId": v.transfer_id, "state": v.state.as_str()}));
        }
        "status" => {
            let id = arg(args, "--id")?.parse().ctx("id")?;
            let v = g.status(id).await.ctx("status")?;
            out(serde_json::to_value(&v).ctx("json")?);
        }
        "message" => {
            let (uid, _) = g.resolve_user(&arg(args, "--to-user")?).await.ctx("kullanıcı")?;
            let conv = g.create_direct(uid).await.ctx("konuşma")?;
            let pending = g.conversation_trust(conv.conversation_id).await.ctx("güven")?;
            let approvals: Vec<(uuid::Uuid, String)> = pending
                .into_iter()
                .map(|p| (p.entry.device_id, p.entry.fingerprint))
                .collect();
            let m = g
                .send_message(conv.conversation_id, &arg(args, "--text")?, None, vec![], &approvals)
                .await
                .ctx("mesaj")?;
            out(json!({"conversationId": conv.conversation_id, "messageId": m.message_id}));
        }
        "sync" => {
            let r = g.sync_messages().await.ctx("sync")?;
            out(json!({"newMessages": r.new_messages, "failed": r.failed.len()}));
        }
        "inbox" => {
            let v = g.inbox().await.ctx("inbox")?;
            out(serde_json::to_value(&v).ctx("json")?);
        }
        "watch" => {
            let dest = PathBuf::from(arg(args, "--dest")?);
            line(&format!("WATCHING pid={}", std::process::id()));
            g.watch(Some(&dest)).await.ctx("watch")?;
            out(json!({"watch": "ended"}));
        }
        _ => return Err(format!("bilinmeyen agent işlemi {op}")),
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let code = match rt.block_on(run(&args)) {
        Ok(()) => 0,
        Err(e) => {
            line(&format!("ERROR {e}"));
            1
        }
    };
    std::process::exit(code);
}
