//! Operations acceptance against real processes: T10 (policy + audit chain), T11 (refusal
//! matrix subset), T12 (local part: disk full, kill -9, node move rehearsal), T13 (local part:
//! socket sampling).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use guide_client::{Guide, TrustDecision};
use serde_json::{Value, json};

use crate::admin::{Admin, http_client};
use crate::cases::{World, world, world_with};
use crate::edge::{only_internal, only_loopback};
use crate::evidence::CaseReport;
use crate::util::{list_files, sql, write_synthetic};
use crate::{Ctx, R};

const TRUST: TrustDecision = TrustDecision {
    accept_new: true,
    accept_changed: false,
};

pub async fn run(case: &str, rep: &mut CaseReport, exe: &Path) -> R<()> {
    match case {
        "T10" => t10(rep, exe).await,
        "T11" => t11(rep, exe).await,
        "T12" => t12(rep, exe).await,
        "T13" => t13(rep, exe).await,
        _ => Err(format!("bilinmeyen {case}")),
    }
}

fn ms(s: &str) -> R<i64> {
    let t = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ctx("tarih")?;
    Ok((t.unix_timestamp_nanos() / 1_000_000) as i64)
}

async fn settings_version(admin: &Admin) -> R<u64> {
    admin.expect(reqwest::Method::GET, "/admin/settings", None, 200).await?["version"]
        .as_u64()
        .ok_or_else(|| "ayar sürümü yok".into())
}

async fn session(w: &World, name: &str) -> R<Guide> {
    let m = if name == "alice" { &w.alice } else { &w.bob };
    let mut g = w.guide(name, None).await?;
    g.login(name, &m.password).await.ctx("giriş")?;
    Ok(g)
}

fn status_of<T>(r: &guide_client::Result<T>) -> String {
    match r {
        Ok(_) => "Ok".into(),
        Err(e) => format!("{} {}", e.status().unwrap_or(0), e.code()),
    }
}

// ------------------------------------------------------------------ T10

async fn t10(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let mut w = world("T10", rep, exe).await?;
    let alice = session(&w, "alice").await?;
    let to = alice
        .resolve_recipient(&w.bob.device_id.to_string())
        .await
        .ctx("alıcı")?;
    let src = w.dir("src")?.join("eski.bin");
    write_synthetic(&src, 10, 1024 * 1024)?;
    let old = alice.send_file(&to, TRUST, &src).await.ctx("eski aktarım")?;
    let old_exp = old.expires_at.clone();

    let v = settings_version(&w.admin).await?;
    w.admin
        .expect(
            reqwest::Method::PATCH,
            "/admin/settings",
            Some(json!({"expectedVersion": v, "ttlSecs": 600, "userQuotaBytes": 5 * 1024 * 1024})),
            200,
        )
        .await?;
    let read_back = w
        .admin
        .expect(reqwest::Method::GET, "/admin/settings", None, 200)
        .await?;
    rep.check(
        "ayar geri okunur (sayfa yenileme)",
        "ttlSecs=600, userQuotaBytes=5 MiB",
        format!("{} {}", read_back["ttlSecs"], read_back["userQuotaBytes"]),
        read_back["ttlSecs"] == 600 && read_back["userQuotaBytes"] == 5 * 1024 * 1024,
    );
    let stale = w
        .admin
        .call(
            reqwest::Method::PATCH,
            "/admin/settings",
            Some(json!({"expectedVersion": v, "ttlSecs": 900})),
        )
        .await?;
    rep.eq("eski sürümle ayar yazımı (eşzamanlı düzenleme)", 409, stale.status);
    rep.eq(
        "mevcut aktarımın TTL'i sabit",
        old_exp.clone(),
        alice.status(old.transfer_id).await.ctx("durum")?.expires_at,
    );

    // New session: policy applies.
    drop(alice);
    let alice = session(&w, "alice").await?;
    let small = w.dir("src")?.join("yeni.bin");
    write_synthetic(&small, 11, 512 * 1024)?;
    let fresh = alice.send_file(&to, TRUST, &small).await.ctx("yeni aktarım")?;
    let (c, e) = (ms(&fresh.created_at)?, ms(&fresh.expires_at)?);
    rep.check(
        "yeni oturumda yeni TTL (600 sn)",
        "expiresAt = ⌊createdAt⌋s + 600 s",
        format!("{} − {}", fresh.expires_at, fresh.created_at),
        e == c / 1000 * 1000 + 600_000,
    );
    let big = w.dir("src")?.join("buyuk.bin");
    write_synthetic(&big, 12, 6 * 1024 * 1024)?;
    let r = alice.send_file(&to, TRUST, &big).await;
    rep.check(
        "kota aşımı (5 MiB kullanıcı kotası, 6 MiB dosya)",
        "507 (kuyruk onayı yok)",
        status_of(&r),
        r.as_ref().err().and_then(|e| e.status()) == Some(507),
    );
    let queued_big = sql(
        &w.edge.db(),
        "SELECT count(*) FROM transfers WHERE size_bytes = 6291456 AND state = 'QUEUED'",
    )?;
    rep.eq("kota reddinde QUEUED aktarım yok", "0", queued_big.as_str());

    // History filter in the masked audit view.
    let audit = w
        .admin
        .call(reqwest::Method::GET, "/admin/audit?type=admin.settings.update", None)
        .await?;
    let text = audit.body.to_string();
    rep.check(
        "geçmiş filtresi: admin.settings.update",
        "200, kayıt var, parola/belirteç yok",
        format!("{} {} bayt", audit.status, text.len()),
        audit.status == 200 && text.contains("admin.settings.update") && !text.contains(&w.alice.password),
    );

    // Audit chain: checkpoint, verify with an external checkpoint copy.
    let (code, out) = w.edge.command(&["audit:checkpoint"], None)?;
    rep.check(
        "audit:checkpoint",
        "çıkış 0",
        format!("{code} {}", out.trim()),
        code == 0,
    );
    let cp = sql(
        &w.edge.db(),
        "SELECT seq || '|' || head_hash || '|' || signature || '|' || key_id FROM checkpoints ORDER BY seq DESC LIMIT 1",
    )?;
    let parts: Vec<&str> = cp.split('|').collect();
    if parts.len() != 4 {
        return Err(format!("kontrol noktası okunamadı: {cp}"));
    }
    let ext = w.dir("audit")?.join("checkpoint.json");
    std::fs::write(&ext, json!({"seq": parts[0].parse::<i64>().ctx("seq")?, "headHash": parts[1], "signature": parts[2], "keyId": parts[3]}).to_string()).ctx("checkpoint")?;
    let ext_s = ext.display().to_string();
    let (code, out) = w.edge.command(&["audit:verify", "--checkpoint", &ext_s], None)?;
    rep.check(
        "audit:verify + dış kontrol noktası (canlı veritabanı)",
        "çıkış 0",
        format!("{code}"),
        code == 0,
    );
    std::fs::write(rep.dir.join("audit-verify-live.txt"), &out).ctx("kanıt")?;

    // Isolated copy: change one record, verify must report it.
    let copy_dir = w.dir("audit-copy")?;
    let copy = copy_dir.join("db.sqlite");
    sql(&w.edge.db(), &format!(".backup '{}'", copy.display()))?;
    let victim = sql(&copy, "SELECT seq FROM audit_events ORDER BY seq LIMIT 1 OFFSET 2")?;
    // The copy's append-only triggers are dropped first: this simulates someone with file access.
    let triggers = sql(
        &copy,
        "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='audit_events'",
    )?;
    for t in triggers.lines() {
        sql(&copy, &format!("DROP TRIGGER {t}"))?;
    }
    sql(
        &copy,
        &format!("UPDATE audit_events SET event = replace(event, '\"type\"', '\"tYpe\"') WHERE seq = {victim}"),
    )?;
    let url = format!("sqlite://{}?mode=rw&journal_mode=wal&busy_timeout=5000", copy.display());
    let (code, out) = w
        .edge
        .command_env(&["audit:verify", "--checkpoint", &ext_s], &[("DATABASE_URL", url)])?;
    std::fs::write(rep.dir.join("audit-verify-tampered-copy.txt"), &out).ctx("kanıt")?;
    rep.check(
        "izole kopyada değiştirilmiş kayıt",
        format!("çıkış 1, seq {victim} raporlanır"),
        format!(
            "{code}: {}",
            out.lines()
                .filter(|l| l.contains("seq"))
                .take(3)
                .collect::<Vec<_>>()
                .join(" / ")
        ),
        code == 1 && out.contains(&format!("seq {victim}")),
    );
    let (code, _) = w.edge.command(&["audit:verify"], None)?;
    rep.eq("canlı zincir kopyadaki değişiklikten etkilenmez", 0, code);
    Ok(())
}

// ------------------------------------------------------------------ T11

fn identity_client(ca: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> R<reqwest::Client> {
    use rustls_pki_types::PrivateKeyDer;
    use rustls_pki_types::pem::PemObject;
    let key = PrivateKeyDer::from_pem_slice(key_pem).ctx("anahtar PEM")?;
    let cfg = guide_client::tls::client_config(ca, Some((cert_pem, key.secret_der()))).map_err(|e| e.to_string())?;
    reqwest::Client::builder()
        .tls_backend_preconfigured((*cfg).clone())
        .no_proxy()
        .build()
        .ctx("http")
}

async fn t11(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let bin = crate::edge::edge_binary_test_clock()?;
    let clock = crate::disk::scratch_root().join(format!("t11-clock-{}", std::process::id()));
    std::fs::write(&clock, "0\n").ctx("saat")?;
    let clock_s = clock.display().to_string();
    let mut w = world_with("T11", rep, exe, Some(bin), "2g", |e| {
        e.extra_env.push(("GUIDE_TEST_CLOCK".into(), clock_s.clone()))
    })
    .await?;
    let base = format!("{}/api/v1", w.edge.url());
    let ca = std::fs::read(w.edge.ca_cert()).ctx("ca")?;
    let alice = session(&w, "alice").await?;
    let bob = session(&w, "bob").await?;
    let alice_http = reqwest::Client::builder()
        .tls_backend_preconfigured((*alice.tls_config()).clone())
        .no_proxy()
        .build()
        .ctx("http")?;

    // Wrong device: bob's token over alice's certificate.
    let bob_token = bob.api.access_token().await.ctx("token")?;
    let r = alice_http
        .get(format!("{base}/me"))
        .bearer_auth(&bob_token)
        .send()
        .await
        .ctx("me")?;
    let (st, body) = (r.status().as_u16(), r.text().await.unwrap_or_default());
    rep.check(
        "yanlış cihaz sertifikası + başkasının belirteci",
        "401 certificate_mismatch, içerik yok",
        format!("{st} {body}"),
        st == 401 && body.contains("certificate_mismatch") && !body.contains("userId"),
    );

    // Only the recipient device downloads: a download lease by the sender is refused.
    let to_bob = alice
        .resolve_recipient(&w.bob.device_id.to_string())
        .await
        .ctx("alıcı")?;
    let src = w.dir("src")?.join("m.bin");
    write_synthetic(&src, 3, 100_000)?;
    let t = alice.send_file(&to_bob, TRUST, &src).await.ctx("gönder")?;
    let r = alice_http
        .post(format!("{base}/transfers/{}/lease", t.transfer_id))
        .bearer_auth(alice.api.access_token().await.ctx("t")?)
        .json(&json!({"kind": "download", "expectedVersion": t.version}))
        .send()
        .await
        .ctx("lease")?;
    rep.check(
        "gönderici indirme kirası alamaz (yalnız hedef cihaz)",
        "403",
        r.status().as_u16(),
        r.status().as_u16() == 403,
    );

    // Service key: works, then revoked → refused.
    let (svc_crt, ca_dir) = (w.root().join("svc.crt"), w.edge.ca_dir().display().to_string());
    let svc_crt_s = svc_crt.display().to_string();
    w.edge.command(
        &[
            "pki:issue-device",
            "--label",
            "svc-metrics",
            "--out",
            &svc_crt_s,
            "--ca-dir",
            &ca_dir,
            "--allow-ca-host-key",
        ],
        None,
    )?;
    let cert_pem = std::fs::read(&svc_crt).ctx("svc crt")?;
    let key_pem = std::fs::read(svc_crt.with_extension("key")).ctx("svc key")?;
    let fp = guide_client::tls::cert_fingerprint(&cert_pem).map_err(|e| e.to_string())?;
    let created = w
        .admin
        .expect(
            reqwest::Method::POST,
            "/admin/service-keys",
            Some(json!({"name": "metrics", "certFingerprint": fp})),
            201,
        )
        .await?;
    let (sid, secret) = (
        created["id"].as_str().unwrap_or_default().to_string(),
        created["secret"].as_str().unwrap_or_default().to_string(),
    );
    let svc = identity_client(&ca, &cert_pem, &key_pem)?;
    let ok = svc
        .get(format!("{base}/metrics"))
        .bearer_auth(&secret)
        .send()
        .await
        .ctx("metrics")?
        .status()
        .as_u16();
    rep.eq("servis anahtarı ile /metrics", 200, ok);
    let users = svc
        .get(format!("{base}/admin/users"))
        .bearer_auth(&secret)
        .send()
        .await
        .ctx("users")?
        .status()
        .as_u16();
    rep.eq("servis anahtarı ile /admin/users (yetki dışı)", 403, users);
    w.admin
        .expect(
            reqwest::Method::DELETE,
            &format!("/admin/service-keys/{sid}"),
            None,
            204,
        )
        .await
        .or(Ok::<Value, String>(Value::Null))?;
    let r = svc
        .get(format!("{base}/metrics"))
        .bearer_auth(&secret)
        .send()
        .await
        .ctx("metrics")?;
    let (st, body) = (r.status().as_u16(), r.text().await.unwrap_or_default());
    rep.check(
        "iptal edilmiş servis anahtarı",
        "401",
        format!("{st} {body}"),
        st == 401 && !body.contains(&secret),
    );

    // TLS 1.2 client.
    let roots = guide_client::tls::load_ca(&ca).map_err(|e| e.to_string())?;
    #[allow(deprecated)]
    let cfg12 = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .ctx("tls12")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let c12 = reqwest::Client::builder()
        .tls_backend_preconfigured(cfg12)
        .no_proxy()
        .build()
        .ctx("http")?;
    let r = c12.get(format!("{base}/health/live")).send().await;
    let msg = r
        .as_ref()
        .map(|r| r.status().as_u16().to_string())
        .unwrap_or_else(|e| format!("{e:?}"));
    rep.check(
        "TLS 1.2 istemcisi",
        "el sıkışma reddi (ProtocolVersion)",
        &msg,
        r.is_err() && msg.contains("ProtocolVersion"),
    );

    // Expired session: the injected clock jumps past the access token lifetime.
    let token = alice.api.access_token().await.ctx("token")?;
    std::fs::write(&clock, format!("{}\n", 2 * 3600 * 1000)).ctx("saat")?;
    let r = alice_http
        .get(format!("{base}/me"))
        .bearer_auth(&token)
        .send()
        .await
        .ctx("me")?;
    let (st, body) = (r.status().as_u16(), r.text().await.unwrap_or_default());
    rep.check(
        "süresi dolmuş erişim belirteci (+2 sa test saati)",
        "401",
        format!("{st} {body}"),
        st == 401,
    );
    std::fs::write(&clock, "0\n").ctx("saat")?;

    // Network outside the allowed CIDR: the policy is narrowed, loopback is refused; the local
    // console restores it.
    let v = settings_version(&w.admin).await?;
    w.admin
        .expect(
            reqwest::Method::PATCH,
            "/admin/settings",
            Some(json!({"expectedVersion": v, "allowedCidrs": ["10.0.0.0/8"]})),
            200,
        )
        .await?;
    let r = http_client(&w.edge, false)?
        .get(format!("{base}/health/ready"))
        .send()
        .await
        .ctx("ready")?;
    rep.check(
        "izin dışı ağ (127.0.0.1 ∉ 10.0.0.0/8)",
        "403",
        r.status().as_u16(),
        r.status().as_u16() == 403,
    );
    let me = alice.api.me().await;
    rep.check(
        "izin dışı ağdan oturumlu istek",
        "403",
        status_of(&me),
        me.as_ref().err().and_then(|e| e.status()) == Some(403),
    );
    let (code, _) = w.edge.command(&["admin:recover-network"], None)?;
    rep.eq("admin:recover-network (yerel konsol)", 0, code);
    let r = http_client(&w.edge, false)?
        .get(format!("{base}/health/live"))
        .send()
        .await
        .ctx("live")?;
    rep.eq("kurtarma sonrası erişim", 200, r.status().as_u16());
    w.admin = Admin::login(&w.edge).await?;
    let _ = std::fs::remove_file(&clock);
    Ok(())
}

// ------------------------------------------------------------------ T12

async fn t12(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let mut w = world("T12", rep, exe).await?;
    let alice = Arc::new(session(&w, "alice").await?);
    let to = alice
        .resolve_recipient(&w.bob.device_id.to_string())
        .await
        .ctx("alıcı")?;

    // (a) Disk full: leave less than the 10 % floor + the file → 507, no QUEUED.
    let free = crate::disk::free_bytes(w.root())?;
    let total = 2u64 * 1024 * 1024 * 1024;
    let keep = total / 10 + 20 * 1024 * 1024;
    let filler = w.root().join("filler.bin");
    let fill = free.saturating_sub(keep);
    let f = std::fs::File::create(&filler).ctx("dolgu")?;
    f.set_len(fill).ctx("dolgu")?;
    // set_len makes a sparse file on APFS; write real blocks.
    drop(f);
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).open(&filler).ctx("dolgu")?;
        let block = vec![0xA5u8; 8 * 1024 * 1024];
        let mut left = fill;
        while left > 0 {
            let n = left.min(block.len() as u64) as usize;
            if f.write_all(&block[..n]).is_err() {
                break;
            }
            left -= n as u64;
        }
        let _ = f.sync_all();
    }
    let after = crate::disk::free_bytes(w.root())?;
    rep.steps
        .push(format!("dolgu {} MB, boş {} MB", fill / 1048576, after / 1048576));
    let src = w.dir("src")?.join("disk.bin");
    write_synthetic(&src, 21, 40 * 1024 * 1024)?;
    let r = alice.send_file(&to, TRUST, &src).await;
    rep.check(
        "alan yetersiz (10 % taban + 40 MB dosya)",
        "507 insufficient_storage",
        status_of(&r),
        r.as_ref().err().and_then(|e| e.status()) == Some(507),
    );
    let q = sql(&w.edge.db(), "SELECT count(*) FROM transfers WHERE state = 'QUEUED'")?;
    rep.eq("sahte kuyruk onayı yok (QUEUED sayısı)", "0", q.as_str());
    std::fs::remove_file(&filler).ctx("dolgu sil")?;
    let _ = std::fs::remove_file(&src);

    // (b) kill -9 during upload → restart reconciles → resumed upload → one delivery.
    let src = w.dir("src")?.join("kesinti.bin");
    write_synthetic(&src, 22, 60 * 1024 * 1024)?;
    let h = alice.begin_send(&to, TRUST, &src, None).await.ctx("hazırla")?;
    let id = h.transfer.transfer_id;
    let objdir = w.edge.data().join("queue/objects").join(id.to_string());
    let a2 = alice.clone();
    let task = tokio::spawn(async move { a2.finish_send(h).await });
    let deadline = Instant::now() + Duration::from_secs(60);
    while list_files(&objdir).len() < 3 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let before = list_files(&objdir).len();
    w.edge.kill9()?;
    rep.steps
        .push(format!("yükleme sırasında kill -9 ({before} parça dosyası yazılmıştı)"));
    let first = tokio::time::timeout(Duration::from_secs(120), task).await;
    let first_err = match first {
        Ok(Ok(r)) => status_of(&r),
        Ok(Err(e)) => format!("görev: {e}"),
        Err(_) => "zaman aşımı".into(),
    };
    rep.check(
        "kesinti anında gönderim tamamlanmış sayılmaz",
        "hata (QUEUED değil)",
        &first_err,
        first_err != "Ok",
    );
    w.edge.start().await?;
    let log = std::fs::read_to_string(w.edge.log()).unwrap_or_default();
    let reconcile = log
        .lines()
        .rfind(|l| l.contains("Uzlaştırma"))
        .unwrap_or("")
        .to_string();
    rep.steps.push(format!("yeniden başlatma: {reconcile}"));
    // Consistency after the kill: every chunk row of the transfer has its file and no file is
    // without a row (the reconcile counters were all 0 in our runs: the kill left no orphan).
    let rows = sql(
        &w.edge.db(),
        &format!("SELECT count(*) FROM chunks WHERE transfer_id='{id}'"),
    )?;
    let files = list_files(&objdir);
    rep.check(
        "kill -9 sonrası yeniden başlatma: parça satırı = disk dosyası (yarım/yetim dosya yok)",
        "satır sayısı = dosya sayısı",
        format!(
            "satır {rows}, dosya {} {:?}; {reconcile}",
            files.len(),
            files.iter().take(4).collect::<Vec<_>>()
        ),
        rows.parse::<usize>().ok() == Some(files.len()) && reconcile.contains("Uzlaştırma"),
    );
    let alice = Arc::new(session(&w, "alice").await?);
    let v = alice.drive_upload(id).await.ctx("devam")?;
    rep.eq("aynı transferId ile devam → QUEUED", "QUEUED", v.state.as_str());
    let bob = session(&w, "bob").await?;
    let o = bob.receive(id, &w.dir("bob-in")?).await.ctx("al")?;
    rep.file_proof("kill -9 sonrası teslim", &src, &o.path)?;
    let n = sql(
        &w.edge.db(),
        &format!("SELECT count(*) FROM receipts WHERE transfer_id='{id}'"),
    )?;
    rep.eq("tek makbuz", "1", n.as_str());

    // (c) Local rehearsal of a node move: stop, move db + data, start a second edge process.
    let src = w.dir("src")?.join("tasima.bin");
    write_synthetic(&src, 23, 5 * 1024 * 1024)?;
    let pending = alice.send_file(&to, TRUST, &src).await.ctx("bekleyen")?;
    rep.eq("taşıma öncesi bekleyen aktarım", "QUEUED", pending.state.as_str());
    drop(bob);
    let old_url = w.edge.url();
    let how = w.edge.stop()?;
    rep.steps.push(format!("1. düğüm durdu: {how}"));
    let new_root = w.root().join("edge-node2");
    let mut node2 = w.edge.relocated(&new_root)?;
    node2.evidence_dir = Some(rep.dir.join("node2"));
    std::fs::create_dir_all(rep.dir.join("node2")).ctx("kanıt")?;
    for f in ["db.sqlite", "db.sqlite-wal", "db.sqlite-shm"] {
        let p = w.edge.root.join(f);
        if p.exists() {
            std::fs::rename(&p, new_root.join(f)).ctx("db taşı")?;
        }
    }
    std::fs::rename(w.edge.data(), node2.data()).ctx("veri taşı")?;
    copy_dir(&w.edge.ca_dir(), &node2.ca_dir())?;
    rep.check(
        "tek yazıcı: eski kökte veritabanı ve veri dizini kalmadı",
        "yok",
        format!("db={} data={}", w.edge.db().exists(), w.edge.data().exists()),
        !w.edge.db().exists() && !w.edge.data().exists(),
    );
    node2.start().await?;
    let old_alive = http_client(&node2, false)?
        .get(format!("{old_url}/api/v1/health/live"))
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .is_ok();
    rep.eq("eski düğüm adresi yanıt vermiyor", false, old_alive);
    let bob_profile = guide_client::Profile::open_in(&w.clients, "bob").map_err(|e| e.to_string())?;
    Guide::init(&bob_profile, &node2.url(), &w.edge.ca_cert()).map_err(|e| e.to_string())?;
    // The service address moved: every client follows it, not only the recipient.
    let alice_profile = guide_client::Profile::open_in(&w.clients, "alice").map_err(|e| e.to_string())?;
    Guide::init(&alice_profile, &node2.url(), &w.edge.ca_cert()).map_err(|e| e.to_string())?;
    let mut bob = w.guide("bob", None).await?;
    bob.login("bob", &w.bob.password).await.ctx("bob giriş (2. düğüm)")?;
    let o = bob
        .receive(pending.transfer_id, &w.dir("bob-in2")?)
        .await
        .ctx("al (2. düğüm)")?;
    rep.file_proof("taşıma sonrası teslim", &src, &o.path)?;
    let first_path = o.path.clone();
    let n = sql(
        &node2.db(),
        &format!(
            "SELECT count(*) FROM receipts WHERE transfer_id='{}'",
            pending.transfer_id
        ),
    )?;
    rep.eq("taşıma sonrası tek makbuz", "1", n.as_str());
    let leases = sql(
        &node2.db(),
        &format!(
            "SELECT count(*) FROM leases WHERE transfer_id='{}'",
            pending.transfer_id
        ),
    )?;
    let in3 = w.dir("bob-in3")?;
    let again = bob.receive(pending.transfer_id, &in3).await;
    rep.steps.push(format!("ikinci receive çağrısı: {}", status_of(&again)));
    // `Ok` here means the journal already holds the delivered file: it returns that path and
    // downloads nothing.
    let same = again.as_ref().map(|o| o.path == first_path).unwrap_or(true);
    rep.check(
        "ikinci receive: yeni dosya yazılmaz, ilk teslimin yolu döner",
        format!("bob-in3 boş, yol {}", first_path.display()),
        format!(
            "bob-in3 {} dosya, {}",
            list_files(&in3).len(),
            again
                .as_ref()
                .map(|o| o.path.display().to_string())
                .unwrap_or_else(|e| e.to_string())
        ),
        list_files(&in3).is_empty() && same,
    );
    let leases2 = sql(
        &node2.db(),
        &format!(
            "SELECT count(*) FROM leases WHERE transfer_id='{}'",
            pending.transfer_id
        ),
    )?;
    let n2 = sql(
        &node2.db(),
        &format!(
            "SELECT count(*) FROM receipts WHERE transfer_id='{}'",
            pending.transfer_id
        ),
    )?;
    rep.check(
        "ikinci teslim yok (yeni kira ve yeni makbuz yok)",
        format!("kira {leases}, makbuz 1"),
        format!("kira {leases2}, makbuz {n2}"),
        leases == leases2 && n2 == "1",
    );

    // (d) Single writer (guide 9): while node 2 serves, a second serve/migrate on the same data
    // directory is refused at start-up by the OS lock; the lock file names node 2's PID.
    let lock = std::fs::read_to_string(node2.data().join("edge.lock")).unwrap_or_default();
    let pid2 = node2.pid().unwrap_or(0);
    rep.check(
        "kilit dosyası nodeId ve çalışan sürecin PID'sini içerir",
        format!("nodeId=…, pid={pid2}"),
        lock.replace('\n', " "),
        lock.contains("nodeId=") && lock.contains(&format!("pid={pid2}")),
    );
    for args in [&["migrate", "--force"][..], &["serve", "--listen", "127.0.0.1:0"][..]] {
        let (code, out) = node2.command(args, None)?;
        rep.check(
            &format!("ikinci yazıcı reddedilir: guide-edge {}", args.join(" ")),
            "çıkış ≠ 0, 'kilitli'",
            format!("çıkış {code}: {}", out.lines().last().unwrap_or("")),
            code != 0 && out.contains("kilitli"),
        );
    }

    // (e) Management backup online, then restore (guide 9): a transfer queued before the backup
    // comes back as an explicit failure, every session ends, no content is restored.
    let src = w.dir("src")?.join("yedek-oncesi.bin");
    write_synthetic(&src, 24, 2 * 1024 * 1024)?;
    let alice = Arc::new(session(&w, "alice").await?);
    let open = alice.send_file(&to, TRUST, &src).await.ctx("yedek öncesi bekleyen")?;
    rep.eq("yedek öncesi bekleyen aktarım", "QUEUED", open.state.as_str());
    let key = w.root().join("yedek.anahtar");
    std::fs::write(&key, "t12-yedek-parolasi-uzun").ctx("anahtar")?;
    let backup = w.root().join("node.gbk");
    let (b, k) = (backup.display().to_string(), key.display().to_string());
    let (code, out) = node2.command(&["backup:create", "--out", &b, "--key-file", &k], None)?;
    rep.check(
        "çevrimiçi yedek (serve çalışırken, VACUUM INTO, şifreli)",
        "çıkış 0",
        format!("çıkış {code}: {}", out.lines().last().unwrap_or("")),
        code == 0,
    );
    let head = std::fs::read(&backup)
        .map(|b| b.get(..8).map(<[u8]>::to_vec).unwrap_or_default())
        .unwrap_or_default();
    rep.eq(
        "yedek dosyası şifreli biçimde (GUIDEBK1)",
        "GUIDEBK1",
        String::from_utf8_lossy(&head).to_string().as_str(),
    );
    let (code, _) = node2.command(&["backup:restore", "--in", &b, "--key-file", &k], None)?;
    rep.check(
        "serve çalışırken geri yükleme reddedilir (tek yazıcı)",
        "çıkış ≠ 0",
        code,
        code != 0,
    );
    node2.stop()?;
    let (code, out) = node2.command(&["backup:restore", "--in", &b, "--key-file", &k], None)?;
    rep.check(
        "geri yükleme (serve durmuşken)",
        "çıkış 0",
        format!(
            "çıkış {code}: {}",
            out.lines().find(|l| l.contains("Geri")).unwrap_or("")
        ),
        code == 0,
    );
    let row = sql(
        &node2.db(),
        &format!(
            "SELECT state || '/' || ifnull(reason,'') FROM transfers WHERE id='{}'",
            open.transfer_id
        ),
    )?;
    rep.eq(
        "elde olmayan kuyruk kaydı açık hata",
        "FAILED/RESTORED_WITHOUT_DATA",
        row.as_str(),
    );
    let sessions = sql(
        &node2.db(),
        "SELECT count(*) FROM auth_sessions WHERE revoked_at IS NULL",
    )?;
    rep.eq("eski oturumların hepsi iptal", "0", sessions.as_str());
    let bodies = sql(&node2.db(), "SELECT count(*) FROM envelopes WHERE body IS NOT NULL")?;
    rep.eq(
        "geri yüklenen veritabanında zarf gövdesi yok (içerik geri gelmez)",
        "0",
        bodies.as_str(),
    );
    node2.start().await?;
    // The backup cannot know later revocations: every device waits for the administrator again.
    let early = session(&w, "alice").await;
    rep.check(
        "geri yükleme sonrası onaysız cihaz giremez",
        "ret",
        if early.is_ok() { "giriş yapıldı" } else { "ret" },
        early.is_err(),
    );
    let device = sql(
        &node2.db(),
        "SELECT d.id FROM devices d JOIN users u ON u.id = d.user_id WHERE u.username = 'alice' AND d.status = 'PENDING'",
    )?;
    std::fs::copy(w.edge.admin_cert(), node2.admin_cert()).ctx("admin.crt")?;
    std::fs::copy(w.edge.admin_key(), node2.admin_key()).ctx("admin.key")?;
    Admin::login(&node2).await?.approve(device.trim()).await?;
    let relog = session(&w, "alice").await;
    rep.check(
        "yönetici onayından sonra kayıt kodu olmadan yeniden giriş",
        "Ok",
        relog.as_ref().err().cloned().unwrap_or_else(|| "Ok".into()),
        relog.is_ok(),
    );
    let st = alice.status(open.transfer_id).await;
    let outcome = match &st {
        Ok(t) => t.state.as_str().to_string(),
        Err(e) => e.code(),
    };
    rep.check(
        "eski oturumla istek reddedilir veya durum FAILED",
        "NOT_LOGGED_IN ya da FAILED",
        &outcome,
        ["NOT_LOGGED_IN", "FAILED"].contains(&outcome.as_str()),
    );
    node2.stop()?;
    rep.notes.push("Eşzamanlı kota ve yarım yazım kolları edge testlerinde: transfers::concurrent_senders_get_the_last_quota_once, transfers::half_written_chunk_is_discarded_and_requested_again; tek yazıcı: hardening::second_writer_is_refused_by_the_data_dir_lock; yedek: hardening::backup_excludes_content_and_restore_fails_open_work_explicitly.".into());
    rep.partial = Some("YEREL PROVA: aynı makinede iki edge süreci, gerçek iki Pi değil; eşzamanlı kota ve yarım yazım süreç içi edge testinde (gerçek süreç öldürme yarım parça anında hedeflenmedi)".into());
    Ok(())
}

fn copy_dir(from: &Path, to: &Path) -> R<()> {
    std::fs::create_dir_all(to).ctx("kopya")?;
    for e in std::fs::read_dir(from).ctx("oku")?.flatten() {
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(e.file_name()))?;
        } else {
            std::fs::copy(&p, to.join(e.file_name())).ctx("kopya")?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ T13

fn lsof(pid: u32) -> Vec<String> {
    let out = std::process::Command::new("/usr/sbin/lsof")
        .args(["-i", "-n", "-P", "-a", "-p", &pid.to_string()])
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

/// The driver process and every process it started (edge, `pki:*`/`migrate` setup commands,
/// agent processes), found again on every sample so short-lived setup processes are included.
fn process_tree(root: u32) -> Vec<u32> {
    let mut all = vec![root];
    let mut i = 0;
    while i < all.len() {
        if let Ok(o) = std::process::Command::new("/usr/bin/pgrep")
            .args(["-P", &all[i].to_string()])
            .output()
        {
            all.extend(
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter_map(|l| l.trim().parse::<u32>().ok()),
            );
        }
        i += 1;
    }
    all
}

async fn t13(rep: &mut CaseReport, exe: &Path) -> R<()> {
    // Sampling starts BEFORE the edge is set up: pki:init, migrate, the edge start, enrollment
    // and login are all inside the observed window.
    let me = std::process::id();
    let stop = Arc::new(AtomicBool::new(false));
    type Sample = (String, u32, Vec<String>);
    let samples: Arc<std::sync::Mutex<Vec<Sample>>> = Default::default();
    let (s2, st2) = (samples.clone(), stop.clone());
    let sampler = std::thread::spawn(move || {
        while !st2.load(Ordering::Relaxed) {
            for pid in process_tree(me) {
                s2.lock().unwrap().push((crate::util::now_rfc3339(), pid, lsof(pid)));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    });
    let w = world("T13", rep, exe).await?;
    rep.steps
        .push("örnekleme kurulumdan önce başladı (pki:init, migrate, serve, kayıt, giriş dahil)".into());
    // STORE/TCP transfer, messaging and administration while sampling.
    let alice = session(&w, "alice").await?;
    let bob = session(&w, "bob").await?;
    let to = alice
        .resolve_recipient(&w.bob.device_id.to_string())
        .await
        .ctx("alıcı")?;
    let src = w.dir("src")?.join("t13.bin");
    write_synthetic(&src, 31, 20 * 1024 * 1024)?;
    let v = alice.send_file(&to, TRUST, &src).await.ctx("gönder")?;
    let o = bob.receive(v.transfer_id, &w.dir("in")?).await.ctx("al")?;
    rep.file_proof("T13 aktarım", &src, &o.path)?;
    let conv = alice
        .create_direct(w.bob.user_id.parse().ctx("uuid")?)
        .await
        .ctx("DIRECT")?
        .conversation_id;
    crate::msgcases::send_text(&alice, conv, "yerel").await?;
    bob.sync_messages().await.ctx("eşitle")?;
    w.admin
        .expect(reqwest::Method::GET, "/admin/dashboard", None, 200)
        .await?;

    // P2P (loopback candidates, test flag) between two agent processes, then the TCP fallback
    // (recipient online without a direct engine → CONNECT_FAILED → TCP), both sampled.
    let dest = w.dir("bob-p2p")?;
    let (c, d) = (w.clients_arg(), dest.display().to_string());
    let bob_dev = w.bob.device_id.to_string();
    for (label, watch_args, seed) in [
        (
            "P2P",
            vec![
                "watch",
                "--clients",
                c.as_str(),
                "--profile",
                "bob",
                "--dest",
                d.as_str(),
                "--p2p-loopback",
            ],
            32u64,
        ),
        (
            "TCP yedek",
            vec![
                "watch",
                "--clients",
                c.as_str(),
                "--profile",
                "bob",
                "--dest",
                d.as_str(),
            ],
            33u64,
        ),
    ] {
        let mut watch = crate::agent::Running::start(&w.exe, &watch_args)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while std::time::Instant::now() < deadline {
            let online = w
                .admin
                .dashboard()
                .await
                .ok()
                .map(|v| v.to_string().contains("\"onlineDevices\":1"))
                .unwrap_or(false);
            if online {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let file = w.dir("src")?.join(format!("t13-{seed}.bin"));
        write_synthetic(&file, seed, 8 * 1024 * 1024)?;
        let f = file.display().to_string();
        let a = crate::agent::run_agent(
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
                &f,
                "--p2p-loopback",
            ],
            Duration::from_secs(300),
        )?;
        let res = a.result.clone()?;
        let id: uuid::Uuid = res["transferId"]
            .as_str()
            .ok_or("transferId yok")?
            .parse()
            .ctx("uuid")?;
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        let mut t = alice.status(id).await.ctx("durum")?;
        while t.state != guide_contracts::TransferState::Delivered && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(300)).await;
            t = alice.status(id).await.ctx("durum")?;
        }
        watch.kill();
        let want = if label == "P2P" {
            guide_contracts::Route::P2p
        } else {
            guide_contracts::Route::Tcp
        };
        rep.check(
            &format!("{label}: örnekleme altında teslim"),
            format!("DELIVERED, rota {want:?}"),
            format!("{} {:?}", t.state.as_str(), t.route),
            t.state == guide_contracts::TransferState::Delivered && t.route == want,
        );
    }
    stop.store(true, Ordering::Relaxed);
    let _ = sampler.join();
    let samples = samples.lock().unwrap().clone();
    let pids: std::collections::BTreeSet<u32> = samples.iter().map(|(_, p, _)| *p).collect();
    rep.check(
        "örneklenen süreç sayısı (sürücü + edge + kurulum + ajanlar)",
        "≥ 3",
        pids.len(),
        pids.len() >= 3,
    );
    let mut lines = vec![];
    let mut all = vec![];
    for (at, pid, socks) in &samples {
        for s in socks {
            lines.push(format!("{at} pid={pid} {s}"));
            all.push(s.clone());
        }
    }
    std::fs::write(rep.dir.join("lsof-samples.txt"), lines.join("\n")).ctx("kanıt")?;
    rep.check(
        "lsof örnekleri alındı (edge + istemci süreci)",
        "> 0 soket satırı",
        all.len(),
        !all.is_empty(),
    );
    // G01 is "no traffic leaves the institution", not "loopback only": ICE host candidates bind on
    // the machine's own LAN/ULA interfaces. Public endpoints fail; LAN ones are reported separately.
    let foreign: Vec<&String> = all
        .iter()
        .filter(|s| !only_internal(std::slice::from_ref(*s)))
        .collect();
    let lan: Vec<&String> = all
        .iter()
        .filter(|s| only_internal(std::slice::from_ref(*s)) && !only_loopback(std::slice::from_ref(*s)))
        .collect();
    rep.check(
        "kurum dışı uç nokta yok",
        "genel (public) adres yok",
        format!(
            "{} örnek, {} genel adres: {:?}",
            samples.len(),
            foreign.len(),
            foreign.iter().take(5).collect::<Vec<_>>()
        ),
        foreign.is_empty(),
    );
    rep.notes.push(format!(
        "{} LAN/ULA soketi: {:?}",
        lan.len(),
        lan.iter().take(5).collect::<Vec<_>>()
    ));
    rep.partial = Some("root/pcap yok: DNS/STUN/telemetri paket düzeyinde gözlenmedi; yalnız 250 ms aralıklı lsof soket örneklemesi (kısa ömürlü UDP soketleri kaçabilir). Örnekleme kurulumdan ÖNCE başlar (sürücü ve başlattığı tüm süreçler); örneklenen akışlar: kurulum/kayıt, STORE aktarımı, mesaj, yönetim, P2P (loopback test bayrağı) ve TCP yedek yolu. DNS çağrısı yokluğu yalnız kod düzeyinde denetlendi (tests/guide no_dns_resolution_outside_configured_hosts)".into());
    Ok(())
}
