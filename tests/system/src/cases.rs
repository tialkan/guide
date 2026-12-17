//! Acceptance scenarios. Each case builds its own world: fresh disk image, fresh edge process
//! on its own port and data directory, admin, and the alice/bob client profiles.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use guide_client::{ClientError, Guide, TrustDecision};
use guide_contracts::{CreateTransferRequest, LeaseKind, LeaseRequest, TransferState};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::admin::{Admin, http_client};
use crate::agent::{Running, run_agent};
use crate::disk::DiskImage;
use crate::edge::{Edge, only_loopback};
use crate::evidence::{CaseReport, Run, Status};
use crate::member::{self, Log, Member};
use crate::util::{list_files, sql, write_synthetic};
use crate::{Ctx, R};

pub const ALL: &[&str] = &[
    "T01", "T02", "T03", "T04", "T05", "T05B", "T06", "T07", "T08", "T09", "T10", "T11", "T12", "T13", "M01", "M02",
    "M03", "M04", "M05", "M06", "D01",
];

const TRUST: TrustDecision = TrustDecision {
    accept_new: true,
    accept_changed: false,
};
pub const TRUST_NEW: TrustDecision = TRUST;

pub fn title(case: &str) -> &'static str {
    match case {
        "T01" => "Yerel kurulum: boş dizin, iki kez göç, serve, hazır, panel varlıkları, dış ağ yok",
        "T02" => "Yönetici, kullanıcı, kayıt kodu, CSR→CA, onay bekleyen cihaz, onay, giriş, yetkisiz ret",
        "T03" => "Boyut sınırları, 1 GB+1 reddi, Unicode ad, ad çakışması",
        "T05" => "Alıcı çevrimiçi, doğrudan yol yok → otomatik TCP, aynı transferId, tek makbuz",
        "T06" => "K2: çevrimdışı alıcı, 10 MB, gönderici ve edge kapanır, edge yeniden başlar, teslim, temizlik",
        "T07" => "TTL sınırı (enjekte saat) ve işçi durdurma",
        "T08" => "Bozuk parça: istemci yayınlamaz, makbuz yok",
        "T09" => "Ret, iptal, kira alma/yenileme/eşzamanlı kira, idempotent oluşturma",
        "T04" => {
            "İki gerçek istemci P2P (loopback): 10 MB ve 100 MB, ICE çifti, kanal sayaçları, edge parça 0, tek makbuz"
        }
        "T05B" => "T05 ek: P2P aktarım ortasında kesilir → TCP, aynı transferId, doğru dosya",
        "T10" => {
            "Yönetici API ile TTL/kota, eski TTL sabit, audit:verify + kontrol noktası, izole kopyada kurcalama tespiti"
        }
        "T11" => {
            "Yetki matrisi alt kümesi: yanlış cihaz, izin dışı CIDR, iptal edilmiş servis anahtarı, TLS 1.2, süresi dolmuş oturum"
        }
        "T12" => "Yerel: alan yetersizliği (507), kill -9 + uzlaştırma, iki düğüm geçişinin yerel provası",
        "T13" => "Yerel: lsof örneklemesiyle yalnız loopback soketleri (paket yakalama yok)",
        "M01" => "Kişisel mesaj çevrimiçi/çevrimdışı",
        "M02" => "Grup: 3 üye, 4 cihaz",
        "M03" => "Üye çıkarılınca yeni mesaj ona sarılmaz",
        "M04" => "Bozuk imza / özet / alıcı kümesi reddi",
        "M05" => "Tam onay sonrası edge gövdesi silinir + imha kaydı",
        "M06" => "Yönetici içerik göremez",
        "D01" => "Masaüstü (guide-desktop worker) uçtan uca: sihirbaz, onay, dosya, makbuz, kişisel/grup mesaj, çıkış",
        _ => "bilinmeyen",
    }
}

/// Field order matters: the edge process stops (Drop) before the disk image is detached.
pub struct World {
    pub edge: Edge,
    pub admin: Admin,
    pub clients: PathBuf,
    pub alice: Member,
    pub bob: Member,
    pub exe: PathBuf,
    pub disk: DiskImage,
}

impl World {
    pub fn root(&self) -> &Path {
        self.disk.path()
    }
    pub fn dir(&self, name: &str) -> R<PathBuf> {
        let d = self.root().join(name);
        std::fs::create_dir_all(&d).ctx("dizin")?;
        Ok(d)
    }
    pub async fn guide(&self, name: &str, log: Option<Log>) -> R<Guide> {
        member::open(&self.clients, name, log).await
    }
    pub fn clients_arg(&self) -> String {
        self.clients.display().to_string()
    }
}

fn bare_edge(case: &str, rep: &mut CaseReport) -> R<(DiskImage, Edge)> {
    bare_edge_with(case, rep, None, "2g")
}

fn bare_edge_with(case: &str, rep: &mut CaseReport, bin: Option<PathBuf>, size: &str) -> R<(DiskImage, Edge)> {
    let disk = DiskImage::create_sized(&format!("a8-{case}-{}", std::process::id()), size)?;
    rep.steps.push(format!(
        "disk imajı: {} ({size} APFS sparse) → {}",
        disk.image.display(),
        disk.mount.display()
    ));
    let root = disk.path().join("edge");
    let mut edge = match bin {
        Some(b) => Edge::with_binary(&root, b)?,
        None => Edge::new(&root)?,
    };
    edge.evidence_dir = Some(rep.dir.clone());
    rep.environment = json!({
        "edgeBinary": edge.bin, "edgeBinarySha256": edge.bin_sha256, "edgeUrl": edge.url(),
        "dataDir": edge.data(), "database": edge.db(), "appBasePath": edge.base_path,
        "diskImage": disk.image, "mount": disk.mount,
    });
    Ok((disk, edge))
}

pub async fn world(case: &str, rep: &mut CaseReport, exe: &Path) -> R<World> {
    world_with(case, rep, exe, None, "2g", |_| {}).await
}

/// `prepare` runs before setup (extra environment, serve arguments).
pub async fn world_with(
    case: &str,
    rep: &mut CaseReport,
    exe: &Path,
    bin: Option<PathBuf>,
    size: &str,
    prepare: impl FnOnce(&mut Edge),
) -> R<World> {
    let (disk, mut edge) = bare_edge_with(case, rep, bin, size)?;
    prepare(&mut edge);
    edge.setup()?;
    edge.start().await?;
    let admin = Admin::login(&edge).await?;
    let clients = member::clients_root(disk.path());
    std::fs::create_dir_all(&clients).ctx("clients")?;
    let alice = member::create(&mut edge, &admin, &clients, "alice", &mut rep.steps).await?;
    let bob = member::create(&mut edge, &admin, &clients, "bob", &mut rep.steps).await?;
    Ok(World {
        edge,
        admin,
        clients,
        alice,
        bob,
        exe: exe.to_path_buf(),
        disk,
    })
}

/// Run one case and add its report to the run.
pub async fn run_case(run: &mut Run, case: &str, exe: &Path) -> R<Status> {
    let mut rep = CaseReport::new(case, title(case));
    rep.dir = run.case_dir(case);
    let res = match case {
        "T01" => t01(&mut rep).await,
        "T02" => t02(&mut rep, exe).await,
        "T03" => t03(&mut rep, exe).await,
        "T05" => t05(&mut rep, exe).await,
        "T06" => t06(&mut rep, exe).await,
        "T07" => t07(&mut rep, exe).await,
        "T08" => t08(&mut rep, exe).await,
        "T09" => t09(&mut rep, exe).await,
        "D01" => crate::desktop_cases::d01(&mut rep).await,
        m if m.starts_with('M') => crate::msgcases::run(m, &mut rep, exe).await,
        "T04" => crate::p2pcases::t04(&mut rep, exe).await,
        "T05B" => crate::p2pcases::t05b(&mut rep, exe).await,
        "T10" | "T11" | "T12" | "T13" => crate::opscases::run(case, &mut rep, exe).await,
        _ => Err(format!("bilinmeyen test {case}")),
    };
    rep.finish(res);
    let st = rep.status.clone();
    run.add(rep)?;
    Ok(st)
}

fn find_key<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Object(m) => m.get(key).or_else(|| m.values().find_map(|x| find_key(x, key))),
        Value::Array(a) => a.iter().find_map(|x| find_key(x, key)),
        _ => None,
    }
}

fn err_text<T>(r: &guide_client::Result<T>) -> String {
    match r {
        Ok(_) => "Ok".into(),
        Err(e) => format!(
            "{} ({})",
            e.code(),
            e.status().map(|s| s.to_string()).unwrap_or_default()
        ),
    }
}

// ------------------------------------------------------------------ T01

async fn t01(rep: &mut CaseReport) -> R<()> {
    let (_disk, mut edge) = bare_edge("T01", rep)?;
    rep.eq("başlangıçta veritabanı yok (boş dizin)", false, edge.db().exists());
    let (m1, m2) = edge.setup()?;
    rep.check(
        "1. göç tabloları oluşturur",
        "migrations ran",
        m1.lines().last().unwrap_or(""),
        m1.contains("migrations ran"),
    );
    rep.check(
        "2. göç değişiklik yapmaz",
        "No pending migrations",
        m2.trim(),
        m2.contains("No pending"),
    );
    let before = sql(
        &edge.db(),
        "SELECT count(*) FROM devices; SELECT count(*) FROM audit_events;",
    )?;
    let (code, out3) = edge.command(&["migrate", "--force"], None)?;
    let after = sql(
        &edge.db(),
        "SELECT count(*) FROM devices; SELECT count(*) FROM audit_events;",
    )?;
    rep.check(
        "yönetici oluşturulduktan sonra 3. göç kayıpsız",
        format!("çıkış 0, sayımlar {before:?}"),
        format!("çıkış {code}, sayımlar {after:?}, {}", out3.trim()),
        code == 0 && before == after,
    );

    edge.start().await?;
    let http = http_client(&edge, false)?;
    let ready = http
        .get(format!("{}/api/v1/health/ready", edge.url()))
        .send()
        .await
        .ctx("ready")?;
    let st = ready.status().as_u16();
    let body: Value = ready.json().await.unwrap_or(Value::Null);
    rep.check(
        "/api/v1/health/ready",
        "200 ve tüm denetimler true",
        format!("{st} {body}"),
        st == 200
            && body["checks"]
                .as_object()
                .is_some_and(|m| m.values().all(|v| v == true)),
    );
    rep.check(
        "disk denetimi gerçek küçük diskte (GUIDE_MIN_FREE_PERCENT verilmedi)",
        "disk=true",
        body["checks"]["disk"].to_string(),
        body["checks"]["disk"] == true,
    );

    let base_url = edge.url();
    let get = |p: &str| {
        let (http, url) = (http.clone(), format!("{base_url}{p}"));
        async move {
            let r = http.get(url).send().await.ctx("get")?;
            let ct = r
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let st = r.status().as_u16();
            let len = r.bytes().await.map(|b| b.len()).unwrap_or(0);
            R::Ok((st, ct, len))
        }
    };
    let css = get("/assets/guide.css").await?;
    rep.check(
        "GET /assets/guide.css (APP_BASE_PATH=çalışma alanı)",
        "200 text/css",
        format!("{} {} {} bayt", css.0, css.1, css.2),
        css.0 == 200 && css.1.starts_with("text/css"),
    );
    let logo = get("/assets/logo.svg").await?;
    rep.check(
        "GET /assets/logo.svg",
        "200",
        format!("{} {}", logo.0, logo.1),
        logo.0 == 200,
    );
    let sockets = edge.sockets();
    rep.check(
        "serve süreci soketleri yalnız loopback (lsof örneklemesi)",
        "yalnız 127.0.0.1",
        format!("{sockets:?}"),
        !sockets.is_empty() && only_loopback(&sockets),
    );

    // Observation only (A0 decides): without APP_BASE_PATH the framework resolves public/ from cwd.
    edge.stop()?;
    edge.base_path = None;
    edge.start().await?;
    let css2 = get("/assets/guide.css").await?;
    rep.notes.push(format!(
        "BULGU (A0 kararı): public/ çatı tarafından taban yoldan sunuluyor. APP_BASE_PATH yokken (cwd = boş çalışma dizini) GET /assets/guide.css → {}. Paket/systemd WorkingDirectory veya APP_BASE_PATH ayarlamalı.",
        css2.0
    ));
    rep.notes.push(
        "Dış ağ: yalnız lsof ile soket örneklemesi yapıldı (root yok, paket yakalama yok). Tam T13 ÇALIŞTIRILAMADI."
            .into(),
    );
    Ok(())
}

// ------------------------------------------------------------------ T02

async fn t02(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let w = world("T02", rep, exe).await?;
    rep.check(
        "alice ve bob: CSR→CA→enroll→onay öncesi giriş reddi→onay→giriş",
        "tamam",
        w.alice.device_id.to_string() + " / " + &w.bob.device_id.to_string(),
        true,
    );
    let bob = w.guide("bob", None).await?;
    let token = bob.api.access_token().await.ctx("token")?;
    // Bob's own device certificate (the session is bound to it) + bob's token.
    let prof = guide_client::Profile::open_in(&w.clients, "bob").map_err(|e| e.to_string())?;
    let key = member::store_for(&w.clients, "bob")?
        .get(guide_client::keystore::ITEM_TLS_KEY)
        .map_err(|e| e.to_string())?
        .ok_or("tls anahtarı yok")?;
    let cert = std::fs::read(prof.cert_path()).ctx("bob sertifika")?;
    let tls = guide_client::tls::client_config(&std::fs::read(w.edge.ca_cert()).ctx("ca")?, Some((&cert, &key)))
        .map_err(|e| e.to_string())?;
    let bob_http = reqwest::Client::builder()
        .tls_backend_preconfigured((*tls).clone())
        .no_proxy()
        .build()
        .ctx("http")?;
    let http = http_client(&w.edge, false)?;
    let r = bob_http
        .post(format!("{}/api/v1/admin/users", w.edge.url()))
        .bearer_auth(&token)
        .json(&json!({"username": "mallory", "displayName": "m", "password": "x".repeat(20), "roles": ["ADMIN"]}))
        .send()
        .await
        .ctx("admin as bob")?;
    let st = r.status().as_u16();
    rep.check("USER rolüyle POST /admin/users", "403", st, st == 403);
    let dir = bob.directory(None).await.ctx("directory")?;
    rep.check(
        "dizinde alice cihazı görünür",
        "var",
        dir.len(),
        dir.iter().any(|e| e.device_id == w.alice.device_id),
    );
    let r = http.get(format!("{}/api/v1/me", w.edge.url())).send().await.ctx("me")?;
    rep.eq("oturumsuz GET /me", 401, r.status().as_u16());
    let token = bob.api.access_token().await.ctx("token")?;
    bob.logout().await.ctx("logout")?;
    let r = bob_http
        .get(format!("{}/api/v1/me", w.edge.url()))
        .bearer_auth(&token)
        .send()
        .await
        .ctx("me")?;
    rep.eq(
        "logout (gövdesiz POST) sonrası eski erişim belirteciyle /me",
        401,
        r.status().as_u16(),
    );
    t02_live(rep, &w).await
}

/// Wait for `session.revoked` on an open socket (other events are skipped).
async fn revoked_event(ws: &mut guide_client::ws::WsStream, secs: u64) -> Option<Value> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(1), guide_client::ws::next_event(ws)).await {
            Ok(Ok(Some(ev))) if ev.kind == guide_contracts::events::SESSION_REVOKED => {
                return serde_json::to_value(&ev).ok();
            }
            Ok(Ok(None)) | Ok(Err(_)) => return None,
            _ => {}
        }
    }
    None
}

async fn open_ws(g: &Guide) -> R<(guide_client::ws::WsStream, String)> {
    let token = g.api.access_token().await.ctx("token")?;
    let mut ws = guide_client::ws::connect(&g.config.edge_url, g.tls_config(), &token)
        .await
        .ctx("ws")?;
    guide_client::ws::send_event(&mut ws, &guide_client::ws::presence_ready())
        .await
        .ctx("presence")?;
    Ok((ws, token))
}

fn device_http(w: &World, g: &Guide) -> R<reqwest::Client> {
    let _ = w;
    reqwest::Client::builder()
        .tls_backend_preconfigured((*g.tls_config()).clone())
        .no_proxy()
        .build()
        .ctx("http")
}

/// T02 ek: certificate renewal, role change and device revocation reach live connections.
async fn t02_live(rep: &mut CaseReport, w: &World) -> R<()> {
    // Renewal (ADR 0005 E05) over the current mTLS session.
    let mut alice = w.guide("alice", None).await?;
    alice.login("alice", &w.alice.password).await.ctx("alice login")?;
    let old_http = device_http(w, &alice)?;
    let old_tls = alice.tls_config();
    let old_fp = guide_client::tls::cert_fingerprint(&std::fs::read(alice.profile.cert_path()).ctx("cert")?)
        .map_err(|e| e.to_string())?;
    let new_fp = alice.renew_certificate().await.ctx("renew")?;
    rep.check(
        "sertifika yenileme: yeni izli sertifika kuruldu",
        "farklı iz",
        format!("{old_fp} → {new_fp}"),
        old_fp != new_fp,
    );
    let me = alice.login("alice", &w.alice.password).await;
    rep.check("yeni sertifikayla giriş", "Ok", err_text(&me), me.is_ok());
    drop(old_http);
    let old_http = reqwest::Client::builder()
        .tls_backend_preconfigured((*old_tls).clone())
        .no_proxy()
        .build()
        .ctx("http")?;
    let r = old_http
        .post(format!("{}/api/v1/auth/login", w.edge.url()))
        .json(&json!({"username": "alice", "password": w.alice.password}))
        .send()
        .await;
    let st = r
        .as_ref()
        .map(|r| r.status().as_u16().to_string())
        .unwrap_or_else(|e| format!("TLS/bağlantı reddi: {e:?}"));
    rep.check(
        "eski (iptal edilmiş) sertifikayla giriş",
        "reddedilir (403 veya TLS reddi)",
        &st,
        r.as_ref().map(|r| !r.status().is_success()).unwrap_or(true),
    );
    let tls_key_next = member::store_for(&w.clients, "alice")?
        .get(guide_client::keystore::ITEM_TLS_KEY_NEXT)
        .map_err(|e| e.to_string())?;
    rep.eq("yenileme sonrası aday anahtar temizlendi", true, tls_key_next.is_none());

    // ADR 0008: the renewal response is lost. The candidate key and CSR were stored before the
    // request (as `renew_certificate` does); the edge issued and revoked the old certificate.
    let store = member::store_for(&w.clients, "alice")?;
    let (cand_key, cand_csr) =
        guide_client::tls::generate_tls_key_and_csr("guide-device-alice").map_err(|e| e.to_string())?;
    store
        .put(guide_client::keystore::ITEM_TLS_KEY_NEXT, &cand_key)
        .map_err(|e| e.to_string())?;
    store
        .put(guide_client::keystore::ITEM_TLS_CSR_NEXT, cand_csr.as_bytes())
        .map_err(|e| e.to_string())?;
    let lost = alice
        .api
        .renew_certificate(&cand_csr)
        .await
        .ctx("renew (yanıt kaybolacak)")?;
    let issued_fp = guide_client::tls::cert_fingerprint(lost.certificate_pem.as_deref().unwrap_or_default().as_bytes())
        .map_err(|e| e.to_string())?;
    drop(lost);
    drop(alice);
    let mut alice = w.guide("alice", None).await?;
    let stuck = alice.login("alice", &w.alice.password).await;
    rep.check(
        "yanıt kaybı: eski sertifika artık geçmiyor",
        "reddedilir",
        err_text(&stuck),
        stuck.is_err(),
    );
    let recovered = alice.renew_certificate().await;
    let recovered_fp = recovered
        .as_ref()
        .map(String::clone)
        .unwrap_or_else(|e| format!("hata: {e}"));
    rep.check(
        "yanıt kaybı: aynı CSR ile kurtarma → aynı sertifika (yeni sertifika üretilmez)",
        &issued_fp,
        &recovered_fp,
        recovered_fp == issued_fp,
    );
    let me = alice.login("alice", &w.alice.password).await;
    rep.check("kurtarılan sertifikayla giriş", "Ok", err_text(&me), me.is_ok());
    rep.eq(
        "kurtarma sonrası aday temizlendi",
        true,
        store
            .get(guide_client::keystore::ITEM_TLS_CSR_NEXT)
            .map_err(|e| e.to_string())?
            .is_none(),
    );

    // Role change: open WS gets session.revoked, the old access token is 401.
    let (mut ws, token) = open_ws(&alice).await?;
    let http = device_http(w, &alice)?;
    w.admin
        .expect(
            reqwest::Method::PATCH,
            &format!("/admin/users/{}", w.alice.user_id),
            Some(json!({"roles": ["USER", "ADMIN"]})),
            200,
        )
        .await?;
    let ev = revoked_event(&mut ws, 10).await;
    rep.check(
        "rol değişikliği → açık WS'ye session.revoked",
        "session.revoked",
        format!("{ev:?}"),
        ev.is_some(),
    );
    let r = http
        .get(format!("{}/api/v1/me", w.edge.url()))
        .bearer_auth(&token)
        .send()
        .await
        .ctx("me")?;
    rep.eq("rol değişikliği sonrası eski belirteçle /me", 401, r.status().as_u16());

    // Device revocation: same for bob.
    let mut bob = w.guide("bob", None).await?;
    bob.login("bob", &w.bob.password).await.ctx("bob login")?;
    let (mut ws, token) = open_ws(&bob).await?;
    let http = device_http(w, &bob)?;
    let r = http
        .get(format!("{}/api/v1/me", w.edge.url()))
        .bearer_auth(&token)
        .send()
        .await
        .ctx("me")?;
    rep.eq("iptal öncesi bob /me (bağlantı açık)", 200, r.status().as_u16());
    w.admin
        .expect(
            reqwest::Method::PATCH,
            &format!("/admin/devices/{}", w.bob.device_id),
            Some(json!({"action": "revoke"})),
            200,
        )
        .await?;
    let ev = revoked_event(&mut ws, 10).await;
    rep.check(
        "cihaz iptali → açık WS'ye session.revoked",
        "session.revoked",
        format!("{ev:?}"),
        ev.is_some(),
    );
    // Same pooled connection (opened before the revocation): the next request is 401.
    let r = http
        .get(format!("{}/api/v1/me", w.edge.url()))
        .bearer_auth(&token)
        .send()
        .await;
    let st = r
        .as_ref()
        .map(|r| r.status().as_u16().to_string())
        .unwrap_or_else(|e| format!("hata: {e:?}"));
    rep.check(
        "cihaz iptali sonrası mevcut bağlantıda sonraki istek",
        "401",
        &st,
        r.as_ref().is_ok_and(|r| r.status().as_u16() == 401),
    );
    // A fresh connection: the edge's CRL verifier refuses the revoked certificate in the handshake.
    let fresh = device_http(w, &bob)?;
    let r = fresh
        .get(format!("{}/api/v1/me", w.edge.url()))
        .bearer_auth(&token)
        .send()
        .await;
    let st = r
        .as_ref()
        .map(|r| r.status().as_u16().to_string())
        .unwrap_or_else(|e| format!("{e:?}"));
    rep.check(
        "cihaz iptali sonrası yeni bağlantı",
        "TLS uyarısı CertificateRevoked",
        &st,
        st.contains("CertificateRevoked"),
    );
    let relog = bob.login("bob", &w.bob.password).await;
    rep.check(
        "iptal edilen cihazla yeniden giriş",
        "reddedilir",
        err_text(&relog),
        relog.is_err(),
    );

    // ADR 0008 reenroll: the administrator revoked the old device; the profile enrolls again
    // with a new code, new TLS key and new device keys, and the admin approves the new print.
    let old_device = w.bob.device_id.to_string();
    let code = w.admin.enrollment_code(&w.bob.user_id).await?;
    let r = bob
        .reenroll(&code, "bob", &w.bob.password, "bob-laptop-2")
        .await
        .ctx("reenroll")?;
    rep.check(
        "yeniden kayıt: yeni cihaz kaydı PENDING",
        "yeni deviceId",
        format!("{} ({})", r.device_id, r.status),
        r.device_id != old_device,
    );
    w.admin.approve(&r.device_id).await?;
    let state = bob
        .wait_enrollment(Duration::from_secs(2), Duration::from_secs(60))
        .await
        .ctx("yoklama")?;
    rep.eq(
        "yeniden kayıt: onay sonrası durum",
        "Approved",
        format!("{state:?}").as_str(),
    );
    let me = bob.login("bob", &w.bob.password).await;
    let me_device = me
        .as_ref()
        .ok()
        .and_then(|m| m.device_id)
        .map(|d| d.to_string())
        .unwrap_or_default();
    rep.check(
        "yeniden kayıt sonrası giriş yeni cihazla",
        &r.device_id,
        &me_device,
        me_device == r.device_id,
    );
    let previous = member::store_for(&w.clients, "bob")?
        .get(guide_client::keystore::ITEM_DEVICE_KEYS_PREVIOUS)
        .map_err(|e| e.to_string())?;
    rep.eq(
        "eski cihaz anahtarları yerel geçmiş için saklandı",
        true,
        previous.is_some(),
    );
    Ok(())
}

// ------------------------------------------------------------------ helpers

async fn send_and_receive(
    rep: &mut CaseReport,
    alice: &Guide,
    bob: &Guide,
    to: &guide_contracts::DirectoryEntry,
    src: &Path,
    dest: &Path,
    label: &str,
) -> R<PathBuf> {
    let v = alice.send_file(to, TRUST, src).await.ctx(&format!("{label} gönder"))?;
    rep.eq(&format!("{label}: gönderim sonrası durum"), "QUEUED", v.state.as_str());
    let o = bob.receive(v.transfer_id, dest).await.ctx(&format!("{label} al"))?;
    rep.eq(&format!("{label}: makbuz gönderildi"), true, o.receipt_sent);
    let s = alice.status(v.transfer_id).await.ctx("status")?;
    rep.eq(&format!("{label}: son durum"), "DELIVERED", s.state.as_str());
    rep.file_proof(label, src, &o.path)?;
    Ok(o.path)
}

async fn queued(
    w: &World,
    alice: &Guide,
    to: &guide_contracts::DirectoryEntry,
    name: &str,
    size: u64,
    seed: u64,
) -> R<(Uuid, PathBuf)> {
    let src = w.dir("src")?.join(name);
    write_synthetic(&src, seed, size)?;
    let v = alice.send_file(to, TRUST, &src).await.ctx("gönder")?;
    if v.state != TransferState::Queued {
        return Err(format!("beklenen QUEUED, gelen {}", v.state.as_str()));
    }
    Ok((v.transfer_id, src))
}

async fn wait_until<F, Fut>(secs: u64, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let end = Instant::now() + Duration::from_secs(secs);
    loop {
        if f().await {
            return true;
        }
        if Instant::now() > end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

// ------------------------------------------------------------------ T03

async fn t03(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let w = world("T03", rep, exe).await?;
    let alice = w.guide("alice", None).await?;
    let bob = w.guide("bob", None).await?;
    let to = alice
        .resolve_recipient(&w.bob.device_id.to_string())
        .await
        .ctx("alıcı")?;
    let dest = w.dir("inbox")?;
    const MIB: u64 = 1_048_576;
    for (i, size) in [0, 1, MIB - 1, MIB, MIB + 1].into_iter().enumerate() {
        let src = w.dir("src")?.join(format!("boyut-{size}.bin"));
        write_synthetic(&src, 300 + i as u64, size)?;
        if let Err(e) = send_and_receive(rep, &alice, &bob, &to, &src, &dest, &format!("{size} bayt")).await {
            rep.check(&format!("{size} bayt aktarım"), "başarılı", e, false);
        }
    }
    // 1 GB + 1: sparse source; client pre-check and edge check separately.
    let big = w.dir("src")?.join("buyuk.bin");
    std::fs::File::create(&big)
        .ctx("sparse")?
        .set_len(guide_contracts::MAX_FILE_BYTES + 1)
        .ctx("sparse")?;
    let r = alice.send_file(&to, TRUST, &big).await;
    rep.check(
        "1 GB+1 bayt: istemci ön denetimi",
        "TooLarge, transfer yaratılmaz",
        err_text(&r),
        matches!(r, Err(ClientError::TooLarge { .. })),
    );
    let req = CreateTransferRequest {
        recipient_device_id: to.device_id,
        size_bytes: guide_contracts::MAX_FILE_BYTES + 1,
        recipient_key_version: to.key_version,
    };
    let r = alice
        .api
        .create_transfer(&req, &guide_client::api::new_idempotency_key())
        .await;
    rep.check(
        "1 GB+1 bayt: edge POST /transfers (istemci atlatılarak)",
        "413",
        err_text(&r),
        matches!(&r, Err(e) if e.status() == Some(413)),
    );
    let out = alice.outbox().await.ctx("outbox")?;
    rep.check(
        "reddedilen büyük dosya için transfer kaydı yok",
        "yok",
        out.len(),
        !out.iter().any(|t| t.size_bytes > guide_contracts::MAX_FILE_BYTES),
    );

    let uni = w.dir("src")?.join("Çalışma Raporu — ğüşıöç İ 日本語 📄.bin");
    write_synthetic(&uni, 31, 123_457)?;
    match send_and_receive(rep, &alice, &bob, &to, &uni, &dest, "Unicode ad").await {
        Ok(p) => {
            let n = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            rep.eq(
                "Unicode ad korunur",
                uni.file_name().unwrap().to_string_lossy().to_string(),
                n,
            );
        }
        Err(e) => {
            rep.check("Unicode ad aktarım", "başarılı", e, false);
        }
    }

    let dest2 = w.dir("inbox-cakisma")?;
    let existing = dest2.join("rapor.txt");
    std::fs::write(&existing, b"MEVCUT DOSYA - korunmali\n").ctx("mevcut")?;
    let before = crate::util::sha256_file(&existing)?;
    let src = w.dir("src-cakisma")?.join("rapor.txt");
    write_synthetic(&src, 77, 5000)?;
    match send_and_receive(rep, &alice, &bob, &to, &src, &dest2, "ad çakışması").await {
        Ok(p) => {
            rep.check(
                "çakışmada yeni ad",
                "rapor.txt dışında bir ad",
                p.display(),
                p != existing,
            );
        }
        Err(e) => {
            rep.check("ad çakışması aktarım", "başarılı", e, false);
        }
    }
    rep.eq(
        "mevcut dosya değişmedi (SHA-256)",
        before,
        crate::util::sha256_file(&existing)?,
    );
    Ok(())
}

// ------------------------------------------------------------------ T05

async fn t05(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let w = world("T05", rep, exe).await?;
    let dest = w.dir("bob-inbox")?;
    let (c, d) = (w.clients_arg(), dest.display().to_string());
    let mut watch = Running::start(&w.exe, &["watch", "--clients", &c, "--profile", "bob", "--dest", &d])?;
    let online = wait_until(20, || async {
        w.admin
            .dashboard()
            .await
            .ok()
            .and_then(|v| find_key(&v, "onlineDevices").and_then(Value::as_u64))
            .unwrap_or(0)
            >= 1
    })
    .await;
    rep.check("bob WS presence.ready (pano onlineDevices)", ">= 1", online, online);
    let log: Log = Arc::new(Mutex::new(vec![]));
    let alice = w.guide("alice", Some(log.clone())).await?;
    let to = alice
        .resolve_recipient(&w.bob.device_id.to_string())
        .await
        .ctx("alıcı")?;
    let src = w.dir("src")?.join("cevrimici-10MB.bin");
    write_synthetic(&src, 5, 10_000_000)?;
    let v = alice.send_file(&to, TRUST, &src).await.ctx("gönder")?;
    let id = v.transfer_id;
    let events = log.lock().unwrap().clone();
    let negotiated = events
        .iter()
        .any(|e| e.contains(&id.to_string()) && e.contains("Negotiating"));
    rep.check(
        "alıcı çevrimiçi → NEGOTIATING gözlendi",
        "State NEGOTIATING",
        negotiated,
        negotiated,
    );
    let fb = events
        .iter()
        .any(|e| e.contains("RouteFallback") && e.contains("ConnectFailed"));
    rep.check(
        "DirectTransport yok → CONNECT_FAILED ile yedek yol",
        "RouteFallback ConnectFailed",
        fb,
        fb,
    );
    let delivered = wait_until(90, || async {
        alice
            .status(id)
            .await
            .map(|t| t.state == TransferState::Delivered)
            .unwrap_or(false)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    watch.pump();
    rep.check("bob otomatik kabul → DELIVERED", "DELIVERED", delivered, delivered);
    let sent = watch
        .lines
        .iter()
        .filter(|l| l.contains("ReceiptSent") && l.contains(&id.to_string()))
        .count();
    rep.eq("bob tarafında aynı transferId için ReceiptSent sayısı", 1, sent);
    let t = alice.status(id).await.ctx("status")?;
    rep.eq(
        "rota",
        "\"TCP\"".to_string(),
        serde_json::to_string(&t.route).unwrap_or_default(),
    );
    rep.eq("transferId korunur", id, t.transfer_id);
    let n = sql(
        &w.edge.db(),
        &format!("SELECT count(*) FROM receipts WHERE transfer_id='{id}'"),
    )?;
    rep.eq("edge'de makbuz sayısı", "1", n.as_str());
    let files = list_files(&dest);
    rep.eq("hedefte tek dosya, .part yok", 1, files.len());
    if let Some(f) = files.first() {
        rep.file_proof("10 MB TCP", &src, &dest.join(f))?;
    }
    watch.kill();
    rep.steps
        .extend(watch.lines.iter().filter(|l| !l.contains("Downloading")).cloned());
    Ok(())
}

// ------------------------------------------------------------------ T06 (K2)

async fn t06(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let mut w = world("T06", rep, exe).await?;
    let online = w
        .admin
        .dashboard()
        .await
        .ok()
        .and_then(|v| find_key(&v, "onlineDevices").and_then(Value::as_u64))
        .unwrap_or(99);
    rep.eq("gönderim öncesi çevrimiçi cihaz (bob WS yok)", 0, online);
    let src = w.dir("src")?.join("k2-10MB.bin");
    write_synthetic(&src, 6, 10_000_000)?;
    let (c, s) = (w.clients_arg(), src.display().to_string());
    let bob_dev = w.bob.device_id.to_string();
    let a = run_agent(
        &w.exe,
        &[
            "send",
            "--clients",
            &c,
            "--profile",
            "alice",
            "--to",
            &bob_dev,
            "--file",
            &s,
        ],
        Duration::from_secs(300),
    )?;
    let res = a.result.clone()?;
    let id: Uuid = res["transferId"]
        .as_str()
        .ok_or("transferId yok")?
        .parse()
        .ctx("uuid")?;
    rep.eq(
        "alice süreci: kuyruk onayı",
        "QUEUED",
        res["state"].as_str().unwrap_or(""),
    );
    rep.eq("alice süreci kapandı (çıkış kodu)", Some(0), a.exit);
    rep.steps
        .push(format!("alice süreci pid={} kapandı; transferId={id}", res["pid"]));
    let negotiating = a.lines.iter().any(|l| l.contains("Negotiating"));
    rep.eq("çevrimdışı alıcıda NEGOTIATING yok (STORE)", false, negotiating);
    let objs = list_files(&w.edge.data().join("queue/objects").join(id.to_string())).len();
    rep.eq("edge diskinde şifreli parça sayısı (10 MB → 10)", 10, objs);

    let how = w.edge.restart().await?;
    rep.steps.push(format!("edge yeniden başlatıldı: {how}"));
    rep.check(
        "edge SIGINT ile düzgün kapandı",
        "SIGINT ile durdu",
        &how,
        how.starts_with("SIGINT ile"),
    );

    let dest = w.dir("bob-inbox")?;
    let d = dest.display().to_string();
    let ids = id.to_string();
    let b = run_agent(
        &w.exe,
        &[
            "receive",
            "--clients",
            &c,
            "--profile",
            "bob",
            "--id",
            &ids,
            "--dest",
            &d,
        ],
        Duration::from_secs(300),
    )?;
    let out = b.result.clone()?;
    rep.eq(
        "bob: makbuz gönderildi",
        true,
        out["receiptSent"].as_bool().unwrap_or(false),
    );
    let bob = w.guide("bob", None).await?;
    let alice = w.guide("alice", None).await?;
    let t = alice.status(id).await.ctx("status")?;
    rep.eq("son durum", "DELIVERED", t.state.as_str());
    let r = alice.api.get_receipt(id).await.ctx("makbuz")?;
    let env_hash = bob
        .journal()
        .ctx("journal")?
        .get(id)
        .map(|e| e.envelope_hash.clone())
        .unwrap_or_default();
    let dirent = alice.resolve_recipient(&bob_dev).await.ctx("dizin")?;
    let ok = guide_crypto::verify_receipt(&r.receipt, &dirent.sign_public_key, id, &env_hash, w.bob.device_id);
    rep.check(
        "makbuz imzası bob'un anahtarıyla doğrulanır (bağımsız, gönderici tarafı)",
        "Ok",
        format!("{ok:?}"),
        ok.is_ok(),
    );
    let n = sql(
        &w.edge.db(),
        &format!("SELECT count(*) FROM receipts WHERE transfer_id='{id}'"),
    )?;
    rep.eq("edge'de makbuz sayısı", "1", n.as_str());
    let path = PathBuf::from(out["path"].as_str().unwrap_or(""));
    rep.file_proof("K2 10 MB", &src, &path)?;
    rep.eq(
        "hedefte yalnız yayımlanan dosya (.part yok)",
        1,
        list_files(&dest).len(),
    );

    // Cleanup worker (30 s tick) must remove ciphertext and envelope body.
    let (db, objdir) = (w.edge.db(), w.edge.data().join("queue/objects").join(id.to_string()));
    let started = Instant::now();
    let cleaned = wait_until(120, || async {
        let chunks = sql(&db, &format!("SELECT count(*) FROM chunks WHERE transfer_id='{id}'")).unwrap_or_default();
        let env = sql(
            &db,
            &format!("SELECT count(*) FROM envelopes WHERE transfer_id='{id}' AND body IS NOT NULL"),
        )
        .unwrap_or_default();
        chunks == "0" && env == "0" && list_files(&objdir).is_empty()
    })
    .await;
    rep.check(
        "temizlik işçisi: parça dosyası, parça satırı, zarf gövdesi yok",
        "hepsi 0",
        format!("{cleaned} ({} sn)", started.elapsed().as_secs()),
        cleaned,
    );
    let cs = sql(&db, &format!("SELECT cleanup_state FROM transfers WHERE id='{id}'"))?;
    rep.eq("transfers.cleanup_state", "DONE", cs.as_str());
    let disp = sql(
        &db,
        &format!("SELECT count(*) FROM disposal_records WHERE transfer_id='{id}'"),
    )
    .unwrap_or_else(|e| e);
    rep.check("imha kaydı", ">= 1", &disp, disp.parse::<u64>().unwrap_or(0) >= 1);
    let e = bob.api.get_envelope(id).await;
    rep.check(
        "teslim sonrası zarf erişimi kapalı",
        "409 terminal | 404 | 410",
        err_text(&e),
        matches!(&e, Err(x) if (x.status() == Some(409) && x.code() == "terminal") || matches!(x.status(), Some(404 | 410))),
    );
    if let Err(x) = &e
        && x.status() == Some(409)
    {
        rep.notes.push("A0 için: terminal aktarımda GET /envelope 409 `terminal` dönüyor (open_or_gone). Kılavuz 7'de 409 sürüm/çakışma, 410 süresi geçmiş kaynak içindir; teslim edilmiş ve imha edilmiş zarf için 410 daha uygun olabilir. Erişim kapalı olduğundan düzeltilmedi.".into());
    }
    rep.steps
        .extend(b.lines.iter().filter(|l| !l.contains("Downloading")).cloned());
    Ok(())
}

// ------------------------------------------------------------------ T08

async fn t08(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let w = world("T08", rep, exe).await?;
    let alice = w.guide("alice", None).await?;
    let bob = w.guide("bob", None).await?;
    let to = alice
        .resolve_recipient(&w.bob.device_id.to_string())
        .await
        .ctx("alıcı")?;
    let (id, _) = queued(&w, &alice, &to, "bozuk-3MB.bin", 3_000_000, 8).await?;
    let objdir = w.edge.data().join("queue/objects").join(id.to_string());
    let files = list_files(&objdir);
    let victim = objdir.join(files.get(1).or(files.first()).ok_or("parça dosyası yok")?);
    let mut b = std::fs::read(&victim).ctx("parça")?;
    let mid = b.len() / 2;
    b[mid] ^= 0x01;
    std::fs::write(&victim, &b).ctx("boz")?;
    rep.steps.push(format!(
        "edge diskinde bir parça dosyasının {mid}. baytı çevrildi: {}",
        victim.display()
    ));
    let dest = w.dir("bob-inbox")?;
    let r = bob.receive(id, &dest).await;
    rep.check("alım reddedilir", "hata", err_text(&r), r.is_err());
    rep.notes.push(format!(
        "ret katmanı: {}",
        match &r {
            Err(e) => format!("{} / {e}", e.code()),
            Ok(_) => "yok".into(),
        }
    ));
    rep.eq("hedefte dosya ve .part yok", 0, list_files(&dest).len());
    rep.eq(
        "istemci günlüğünde kayıt yok",
        true,
        bob.journal().ctx("journal")?.get(id).is_none(),
    );
    let t = alice.status(id).await.ctx("status")?;
    rep.check(
        "DELIVERED değil",
        "≠ DELIVERED",
        t.state.as_str(),
        t.state != TransferState::Delivered,
    );
    let rc = alice.api.get_receipt(id).await;
    rep.check("başarı makbuzu yok", "hata (404)", err_text(&rc), rc.is_err());
    let n = sql(
        &w.edge.db(),
        &format!("SELECT count(*) FROM receipts WHERE transfer_id='{id}'"),
    )?;
    rep.eq("edge'de makbuz satırı", "0", n.as_str());
    let id_a = id;

    // B: a compromised edge serves the tampered chunk (its own DB hash also rewritten), so only
    // the client's envelope hash list / AEAD can catch it.
    let (id, _) = queued(&w, &alice, &to, "bozuk-istemci-3MB.bin", 3_000_000, 81).await?;
    let objdir = w.edge.data().join("queue/objects").join(id.to_string());
    let key = sql(
        &w.edge.db(),
        &format!("SELECT object_key FROM chunks WHERE transfer_id='{id}' AND idx=2"),
    )?;
    let victim = objdir.join(Path::new(&key).file_name().ok_or("object_key")?);
    let mut b = std::fs::read(&victim).ctx("parça B")?;
    let mid = b.len() / 3;
    b[mid] ^= 0x80;
    std::fs::write(&victim, &b).ctx("boz B")?;
    let h = guide_crypto::sha256_b64(&b);
    let st = std::process::Command::new("/usr/bin/sqlite3")
        .arg(w.edge.db())
        .arg(format!(
            "UPDATE chunks SET cipher_hash='{h}' WHERE transfer_id='{id}' AND idx=2"
        ))
        .status()
        .ctx("sqlite3")?;
    rep.check(
        "B: edge DB özeti de değiştirildi (kötü niyetli edge benzetimi)",
        "0",
        st,
        st.success(),
    );
    let dest_b = w.dir("bob-inbox-b")?;
    let r = bob.receive(id, &dest_b).await;
    rep.check(
        "B: istemci doğrulaması reddeder",
        "Crypto hatası",
        err_text(&r),
        matches!(r, Err(ClientError::Crypto(_))),
    );
    rep.notes.push(format!(
        "B ret: {}",
        match &r {
            Err(e) => e.to_string(),
            Ok(_) => "yok".into(),
        }
    ));
    rep.eq("B: hedefte dosya ve .part yok", 0, list_files(&dest_b).len());
    rep.eq(
        "B: istemci günlüğünde kayıt yok",
        true,
        bob.journal().ctx("journal")?.get(id).is_none(),
    );
    let rc = alice.api.get_receipt(id).await;
    rep.check("B: başarı makbuzu yok", "hata (404)", err_text(&rc), rc.is_err());

    // Kılavuz 6.2.3: a corrupt queue must not be shown as deliverable. State after the lease lapses:
    // ... and after at least one cleanup tick (30 s) that releases dead leases.
    tokio::time::sleep(Duration::from_secs(guide_contracts::LEASE_SECS + 35)).await;
    let t = alice.status(id_a).await.ctx("status")?;
    let inbox = bob.inbox().await.ctx("inbox")?;
    let offered = inbox
        .iter()
        .any(|x| x.transfer_id == id_a && x.state == TransferState::Queued);
    rep.check(
        "A: bozuk kuyruk kira düştükten sonra teslim edilebilir (QUEUED) gösterilmez",
        "FAILED (CHUNK_CORRUPT), gelen kutusunda QUEUED değil",
        format!("{} {:?}", t.state.as_str(), t.reason),
        !offered && t.state == TransferState::Failed,
    );
    Ok(())
}

// ------------------------------------------------------------------ T09

async fn t09(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let w = world("T09", rep, exe).await?;
    let alice = w.guide("alice", None).await?;
    let bob = w.guide("bob", None).await?;
    let to = alice
        .resolve_recipient(&w.bob.device_id.to_string())
        .await
        .ctx("alıcı")?;
    let dest = w.dir("bob-inbox")?;

    // Reject
    let (id, _) = queued(&w, &alice, &to, "ret.bin", 200_000, 91).await?;
    let r = bob.reject(id).await.ctx("reject")?;
    rep.eq("bob reddetti → durum", "REJECTED", r.state.as_str());
    rep.eq(
        "gönderici görür",
        "REJECTED",
        alice.status(id).await.ctx("st")?.state.as_str(),
    );
    let rr = bob.receive(id, &dest).await;
    rep.check("reddedilen aktarım alınamaz", "hata", err_text(&rr), rr.is_err());

    // Cancel
    let (id, _) = queued(&w, &alice, &to, "iptal.bin", 200_000, 92).await?;
    let c = alice.cancel(id).await.ctx("cancel")?;
    rep.eq("alice iptal etti → durum", "CANCELLED", c.state.as_str());
    let rr = bob.receive(id, &dest).await;
    rep.check("iptal edilen aktarım alınamaz", "hata", err_text(&rr), rr.is_err());
    let rr = bob.reject(id).await;
    rep.check(
        "iptal sonrası ret kesin sonucu değiştirmez",
        "hata (409/410)",
        err_text(&rr),
        rr.is_err(),
    );
    rep.eq("ret/iptal sonrası hedef boş", 0, list_files(&dest).len());

    // Lease: acquire (= accept), renew with the same id, concurrent second lease, chunk with lease.
    let (id, src) = queued(&w, &alice, &to, "kira-2MB.bin", 2_000_000, 93).await?;
    let v = bob.status(id).await.ctx("st")?;
    let l1 = bob
        .api
        .lease(
            id,
            &LeaseRequest {
                kind: LeaseKind::Download,
                expected_version: v.version,
                lease_id: None,
            },
        )
        .await
        .ctx("kira")?;
    rep.eq(
        "kira alımı → DOWNLOADING (kabul = indirme kirası)",
        "DOWNLOADING",
        bob.status(id).await.ctx("st")?.state.as_str(),
    );
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let l2 = bob
        .api
        .lease(
            id,
            &LeaseRequest {
                kind: LeaseKind::Download,
                expected_version: l1.version,
                lease_id: Some(l1.lease_id),
            },
        )
        .await;
    match &l2 {
        Ok(l2) => {
            rep.eq("yenileme aynı kira kimliğini döner", l1.lease_id, l2.lease_id);
            rep.check(
                "yenileme süreyi uzatır",
                format!("> {}", l1.expires_at),
                &l2.expires_at,
                l2.expires_at > l1.expires_at,
            );
        }
        Err(e) => {
            rep.check(
                "kira yenileme (istemci gövdesi)",
                "200",
                format!("{} {e}", e.code()),
                false,
            );
        }
    }
    let l3 = bob
        .api
        .lease(
            id,
            &LeaseRequest {
                kind: LeaseKind::Download,
                expected_version: l1.version,
                lease_id: None,
            },
        )
        .await;
    rep.check(
        "eşzamanlı ikinci kira reddedilir",
        "409",
        err_text(&l3),
        matches!(&l3, Err(e) if e.status() == Some(409)),
    );
    let ch = bob.api.get_chunk(id, 1, l1.lease_id).await;
    rep.check(
        "kira ile parça okunur",
        "1 MiB + 16 bayt",
        format!("{:?}", ch.as_ref().map(Vec::len).map_err(|e| e.code())),
        ch.as_ref().is_ok_and(|b| b.len() == 1_048_576 + 16),
    );
    let bad = bob.api.get_chunk(id, 1, Uuid::new_v4()).await;
    rep.check(
        "yanlış kira kimliğiyle parça okunmaz",
        "hata",
        err_text(&bad),
        bad.is_err(),
    );
    // After the lease lapses (15 s) a new accept must succeed and deliver once.
    tokio::time::sleep(Duration::from_secs(guide_contracts::LEASE_SECS + 2)).await;
    match bob.receive(id, &dest).await {
        Ok(o) => {
            rep.eq("kira düştükten sonra yeniden kabul → makbuz", true, o.receipt_sent);
            rep.file_proof("kira sonrası 2 MB", &src, &o.path)?;
        }
        Err(e) => {
            rep.check(
                "kira düştükten sonra yeniden kabul",
                "başarılı",
                format!("{} {e}", e.code()),
                false,
            );
        }
    }

    // Idempotent create
    let key = guide_client::api::new_idempotency_key();
    let req = CreateTransferRequest {
        recipient_device_id: to.device_id,
        size_bytes: 10,
        recipient_key_version: to.key_version,
    };
    let a = alice.api.create_transfer(&req, &key).await.ctx("create")?;
    let b = alice.api.create_transfer(&req, &key).await.ctx("create tekrar")?;
    rep.eq("aynı anahtar+gövde → aynı transfer", a.transfer_id, b.transfer_id);
    let req2 = CreateTransferRequest { size_bytes: 11, ..req };
    let c = alice.api.create_transfer(&req2, &key).await;
    rep.check(
        "aynı anahtar, farklı gövde",
        "409",
        err_text(&c),
        matches!(&c, Err(e) if e.status() == Some(409)),
    );
    let _ = alice.api.cancel(a.transfer_id, a.version).await;
    Ok(())
}

// ------------------------------------------------------------------ T07

fn rfc3339_ms(s: &str) -> R<i64> {
    let t = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ctx("tarih")?;
    Ok((t.unix_timestamp_nanos() / 1_000_000) as i64)
}

fn set_clock(path: &Path, abs_ms: i64) -> R<()> {
    std::fs::write(path, format!("={abs_ms}\n")).ctx("saat dosyası")
}

async fn t07(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let bin = crate::edge::edge_binary_test_clock()?;
    rep.steps
        .push(format!("test-clock edge: {} (ayrı hedef dizini)", bin.display()));
    let clock = crate::disk::scratch_root().join(format!("t07-clock-{}", std::process::id()));
    std::fs::write(&clock, "0\n").ctx("saat")?;
    let clock_s = clock.display().to_string();
    let mut w = world_with("T07", rep, exe, Some(bin), "2g", |e| {
        e.extra_env.push(("GUIDE_TEST_CLOCK".into(), clock_s.clone()));
        e.serve_args.push("--no-cleanup".into());
    })
    .await?;
    let ready = http_client(&w.edge, false)?
        .get(format!("{}/api/v1/health/ready", w.edge.url()))
        .send()
        .await
        .ctx("ready")?;
    rep.eq(
        "serve --no-cleanup: /health/ready (işçi yok → hazır değil)",
        503,
        ready.status().as_u16(),
    );

    let settings = w
        .admin
        .expect(reqwest::Method::GET, "/admin/settings", None, 200)
        .await?;
    let v = settings["version"].as_u64().ok_or("ayar sürümü yok")?;
    w.admin
        .expect(
            reqwest::Method::PATCH,
            "/admin/settings",
            Some(json!({"expectedVersion": v, "ttlSecs": 300})),
            200,
        )
        .await?;
    let alice = w.guide("alice", None).await?;
    let bob = w.guide("bob", None).await?;
    let to = alice
        .resolve_recipient(&w.bob.device_id.to_string())
        .await
        .ctx("alıcı")?;
    let (id, _src) = queued(&w, &alice, &to, "ttl.bin", 1024 * 1024, 7).await?;
    let view = bob.status(id).await.ctx("durum")?;
    let expires_s = view.expires_at.clone();
    let expires = rfc3339_ms(&expires_s)?;
    let created = rfc3339_ms(&view.created_at)?;
    // Edge contract: expiresAt = (floor(createdAt to the second) + ttlSecs) s.
    rep.check(
        "TTL 300 sn ile oluşturuldu",
        "expiresAt = ⌊createdAt⌋s + 300000 ms",
        format!("{} (createdAt {})", expires, created),
        expires == created / 1000 * 1000 + 300_000,
    );
    w.admin
        .expect(
            reqwest::Method::PATCH,
            "/admin/settings",
            Some(json!({"expectedVersion": v + 1, "ttlSecs": 3600})),
            200,
        )
        .await?;
    rep.eq(
        "TTL ayarı 3600'e çıkınca mevcut aktarımın expiresAt'i",
        expires_s.clone(),
        bob.status(id).await.ctx("durum")?.expires_at,
    );

    let objdir = w.edge.data().join("queue/objects").join(id.to_string());
    let probe = |label: &'static str| {
        let (bob, id) = (&bob, id);
        async move {
            let env = bob.api.get_envelope(id).await;
            let st = bob.status(id).await;
            (
                label,
                env.as_ref()
                    .err()
                    .and_then(|e| e.status())
                    .unwrap_or(if env.is_ok() { 200 } else { 0 }),
                st.map(|s| (s.state.as_str().to_string(), s.reason)).ok(),
            )
        }
    };
    set_clock(&clock, expires - 1)?;
    let (_, code, st) = probe("önce").await;
    rep.eq("saat = expiresAt − 1 ms: GET /envelope", 200, code);
    rep.check(
        "saat = expiresAt − 1 ms: durum",
        "QUEUED",
        format!("{st:?}"),
        st.as_ref().is_some_and(|s| s.0 == "QUEUED"),
    );
    set_clock(&clock, expires)?;
    let (_, code, st) = probe("eşit").await;
    rep.eq("saat = expiresAt: GET /envelope", 410, code);
    rep.check(
        "saat = expiresAt: durum",
        "EXPIRED / TTL_EXPIRED",
        format!("{st:?}"),
        st.as_ref()
            .is_some_and(|s| s.0 == "EXPIRED" && s.1.as_deref() == Some("TTL_EXPIRED")),
    );
    set_clock(&clock, expires + 1)?;
    let (_, code, _) = probe("sonra").await;
    rep.eq("saat = expiresAt + 1 ms: GET /envelope", 410, code);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let files_while_stopped = list_files(&objdir).len();
    rep.check(
        "işçi durdurulmuşken (--no-cleanup) parça dosyaları duruyor",
        "> 0",
        files_while_stopped,
        files_while_stopped > 0,
    );
    let disp0 = sql(
        &w.edge.db(),
        &format!("SELECT count(*) FROM disposal_records WHERE transfer_id='{id}'"),
    )?;
    rep.eq("işçi durmuşken imha kaydı", "0", disp0.as_str());

    let (code, out) = w.edge.command(&["guide:cleanup"], None)?;
    rep.steps.push(format!("guide:cleanup → {code}: {}", out.trim()));
    let report: Value = out
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str(l.trim()).ok())
        .unwrap_or(Value::Null);
    rep.check(
        "guide:cleanup (işçi yeniden çalıştı)",
        "çıkış 0, disposed ≥ 1",
        format!("{code} {report}"),
        code == 0 && report["disposed"].as_u64().unwrap_or(0) >= 1,
    );
    rep.eq("temizlik sonrası parça dizini", 0, list_files(&objdir).len());
    let chunks = sql(
        &w.edge.db(),
        &format!("SELECT count(*) FROM chunks WHERE transfer_id='{id}'"),
    )?;
    rep.eq("temizlik sonrası parça satırı", "0", chunks.as_str());
    let env = sql(
        &w.edge.db(),
        &format!("SELECT count(*) FROM envelopes WHERE transfer_id='{id}' AND body IS NOT NULL"),
    )?;
    rep.eq("temizlik sonrası zarf gövdesi", "0", env.as_str());
    let disp = sql(
        &w.edge.db(),
        &format!("SELECT result, physical_verified FROM disposal_records WHERE transfer_id='{id}'"),
    )?;
    rep.check(
        "imha kaydı (physical_verified=1)",
        "1 kayıt, physical_verified=1",
        &disp,
        disp.lines().count() == 1 && disp.ends_with("|1"),
    );
    let (_, code, st) = probe("temizlik sonrası").await;
    rep.check(
        "temizlik sonrası erişim kapalı",
        "410 / EXPIRED",
        format!("{code} {st:?}"),
        code == 410 && st.as_ref().is_some_and(|s| s.0 == "EXPIRED"),
    );
    rep.notes.push("Saat: test-clock ikilisi, GUIDE_TEST_CLOCK dosyasına `=<unix ms>` yazılarak uygulama saati dondurulur (1 ms sınır). TLS sertifika süreleri gerçek saatle denetlenir.".into());
    w.edge.stop()?;
    let _ = std::fs::remove_file(&clock);
    Ok(())
}
