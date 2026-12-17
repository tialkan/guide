//! T04 (direct WebRTC path between two client processes) and T05B (direct transfer cut in the
//! middle → TCP). Same host: loopback candidates are enabled with the test-only
//! `allow_loopback` flag (`acceptance agent ... --p2p-loopback`); this is not two devices.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use guide_contracts::{Route, TransferState};
use serde_json::Value;
use uuid::Uuid;

use crate::agent::{Running, run_agent};
use crate::cases::{World, world};
use crate::evidence::CaseReport;
use crate::member::Log;
use crate::util::{list_files, sql, write_synthetic};
use crate::{Ctx, R};

const LOOPBACK_NOTE: &str = "SINIR: iki istemci aynı makinede ayrı süreçler; ICE adayları loopback'e test bayrağı (allow_loopback, --p2p-loopback) ile açıldı. Bu gerçek iki cihaz ve gerçek LAN değildir; üretim varsayılanı loopback'i reddeder.";

fn evidence_lines(w: &World, profile: &str, id: Uuid) -> Vec<Value> {
    let p = w.clients.join("profiles").join(profile).join("p2p-evidence.jsonl");
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["transferId"] == id.to_string())
        .collect()
}

async fn wait_online(w: &World) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(v) = w.admin.dashboard().await
            && v.to_string().contains("onlineDevices")
            && find_u64(&v, "onlineDevices") >= 1
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

fn find_u64(v: &Value, key: &str) -> u64 {
    match v {
        Value::Object(m) => m
            .get(key)
            .and_then(Value::as_u64)
            .or_else(|| m.values().map(|x| find_u64(x, key)).max())
            .unwrap_or(0),
        Value::Array(a) => a.iter().map(|x| find_u64(x, key)).max().unwrap_or(0),
        _ => 0,
    }
}

fn copy_evidence(w: &World, rep: &CaseReport) {
    for p in ["alice", "bob"] {
        let _ = std::fs::copy(
            w.clients.join("profiles").join(p).join("p2p-evidence.jsonl"),
            rep.dir.join(format!("p2p-evidence-{p}.jsonl")),
        );
    }
}

pub async fn t04(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let w = world("T04", rep, exe).await?;
    let dest = w.dir("bob-inbox")?;
    let (c, d) = (w.clients_arg(), dest.display().to_string());
    let mut watch = Running::start(
        &w.exe,
        &[
            "watch",
            "--clients",
            &c,
            "--profile",
            "bob",
            "--dest",
            &d,
            "--p2p-loopback",
        ],
    )?;
    let on = wait_online(&w).await;
    rep.check("bob ayrı süreçte çevrimiçi (presence.ready)", "true", on, on);
    let alice = w.guide("alice", None).await?;
    let bob_dev = w.bob.device_id.to_string();
    let mut sent = vec![];
    for (size, label, seed) in [(10_000_000u64, "10 MB", 41u64), (100_000_000, "100 MB", 42)] {
        let src = w.dir("src")?.join(format!("p2p-{size}.bin"));
        write_synthetic(&src, seed, size)?;
        let s = src.display().to_string();
        let started = Instant::now();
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
                "--p2p-loopback",
            ],
            Duration::from_secs(600),
        )?;
        let res = a.result.clone()?;
        let id: Uuid = res["transferId"]
            .as_str()
            .ok_or("transferId yok")?
            .parse()
            .ctx("uuid")?;
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut t = alice.status(id).await.ctx("durum")?;
        while t.state != TransferState::Delivered && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(300)).await;
            t = alice.status(id).await.ctx("durum")?;
        }
        let secs = started.elapsed().as_secs_f64();
        rep.steps.push(format!(
            "{label}: transferId={id}, gönderen süreci çıkış {:?}, {secs:.1} sn",
            a.exit
        ));
        rep.eq(&format!("{label}: son durum"), "DELIVERED", t.state.as_str());
        rep.eq(&format!("{label}: rota"), Route::P2p, t.route);
        let chunks = sql(
            &w.edge.db(),
            &format!("SELECT count(*) FROM chunks WHERE transfer_id='{id}'"),
        )?;
        rep.eq(&format!("{label}: edge'de parça satırı"), "0", chunks.as_str());
        let objs = list_files(&w.edge.data().join("queue/objects").join(id.to_string())).len();
        rep.eq(&format!("{label}: edge diskinde parça dosyası"), 0, objs);
        let receipts = sql(
            &w.edge.db(),
            &format!("SELECT count(*) FROM receipts WHERE transfer_id='{id}'"),
        )?;
        rep.eq(&format!("{label}: tek makbuz"), "1", receipts.as_str());
        let out = dest.join(t.transfer_id.to_string());
        let file = list_files(&dest).into_iter().find(|f| {
            let p = dest.join(f);
            std::fs::metadata(&p).map(|m| m.len() == size).unwrap_or(false)
                && crate::util::sha256_file(&p).ok() == crate::util::sha256_file(&src).ok()
        });
        let _ = out;
        match file {
            Some(f) => {
                rep.file_proof(&format!("{label} P2P"), &src, &dest.join(f))?;
            }
            None => {
                rep.check(&format!("{label}: hedefte aynı dosya"), "var", "yok", false);
            }
        }
        sent.push((label, size, id));
    }
    // Both processes append their evidence after the transfer settles; give the recipient's
    // watch process a moment to write its line.
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline
        && sent.iter().any(|(_, _, id)| {
            !has_final(&evidence_lines(&w, "bob", *id)) || !has_final(&evidence_lines(&w, "alice", *id))
        })
    {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    for (label, size, id) in sent {
        for (profile, role) in [("alice", "sender"), ("bob", "recipient")] {
            let ev = evidence_lines(&w, profile, id);
            let e = ev
                .iter()
                .rev()
                .find(|e| e["role"] == role && e["outcome"] != "CHANNEL_OPEN")
                .cloned()
                .unwrap_or(Value::Null);
            let open = ev
                .iter()
                .find(|e| e["role"] == role && e["outcome"] == "CHANNEL_OPEN")
                .cloned()
                .unwrap_or(Value::Null);
            rep.check(
                &format!(
                    "{label}: {profile} seçili çift kanal açılır açılmaz kaydedildi (CHANNEL_OPEN = son kayıt çifti)"
                ),
                "aynı yerel/uzak adres",
                format!(
                    "{}:{} ↔ {}:{}",
                    open["localIp"], open["localPort"], open["remoteIp"], open["remotePort"]
                ),
                !open.is_null() && same_pair(&open, &e),
            );
            let pair = format!(
                "{}:{} ({}) ↔ {}:{} ({}) kanal gönderilen={} alınan={} ice gönderilen={} alınan={} parça={} sonuç={}",
                e["localIp"],
                e["localPort"],
                e["localScope"],
                e["remoteIp"],
                e["remotePort"],
                e["remoteScope"],
                e["channelBytesSent"],
                e["channelBytesReceived"],
                e["iceBytesSent"],
                e["iceBytesReceived"],
                e["chunks"],
                e["outcome"]
            );
            let bytes = if role == "sender" {
                e["channelBytesSent"].as_u64()
            } else {
                e["channelBytesReceived"].as_u64()
            }
            .unwrap_or(0);
            rep.check(
                &format!("{label}: {profile} ({role}) seçili ICE çifti ve kanal sayaçları"),
                format!("yerel çift, kanal baytı ≥ {size}"),
                pair,
                !e.is_null() && e["localIp"].is_string() && bytes >= size,
            );
        }
    }
    watch.kill();
    copy_evidence(&w, rep);
    rep.notes.push(LOOPBACK_NOTE.into());
    rep.partial = Some("aynı makinede loopback; iki gerçek cihaz/LAN değil".into());
    Ok(())
}

pub async fn t05b(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let w = world("T05B", rep, exe).await?;
    let dest = w.dir("bob-inbox")?;
    let (c, d) = (w.clients_arg(), dest.display().to_string());
    let mut watch = Running::start(
        &w.exe,
        &[
            "watch",
            "--clients",
            &c,
            "--profile",
            "bob",
            "--dest",
            &d,
            "--p2p-loopback",
        ],
    )?;
    let on = wait_online(&w).await;
    rep.check("bob ayrı süreçte çevrimiçi", "true", on, on);
    let log: Log = Arc::new(Mutex::new(vec![]));
    let alice = Arc::new(
        w.guide("alice", Some(log.clone()))
            .await?
            .with_p2p(guide_client::p2p::P2pConfig {
                allow_loopback: true,
                ..Default::default()
            }),
    );
    let to = alice
        .resolve_recipient(&w.bob.device_id.to_string())
        .await
        .ctx("alıcı")?;
    let src = w.dir("src")?.join("kesik-100MB.bin");
    write_synthetic(&src, 51, 100_000_000)?;
    let (a2, src2, to2) = (alice.clone(), src.clone(), to.clone());
    let task = tokio::spawn(async move { a2.send_file(&to2, crate::cases::TRUST_NEW, &src2).await });
    // Cut while the direct stream is running: the sender reports direct progress (Uploading
    // with nothing on the edge disk); then the recipient process is killed (the channel drops,
    // no further ACKs → the sender's stall timer).
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut direct_seen = false;
    let mut cut_at = String::new();
    while Instant::now() < deadline {
        let l = log.lock().unwrap().clone();
        let negotiated = l.iter().any(|e| e.contains("Negotiating"));
        if let Some(up) = l.iter().rev().find(|e| e.contains("Uploading") && e.contains("done: ")) {
            let done: u64 = up
                .split("done: ")
                .nth(1)
                .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            let on_edge = sql(&w.edge.db(), "SELECT count(*) FROM chunks").unwrap_or_default();
            if negotiated && done >= 8 && on_edge == "0" {
                direct_seen = true;
                cut_at = format!("{up} (edge parça satırı {on_edge})");
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    rep.steps.push(format!("kesme anı: {cut_at}"));
    watch.kill();
    rep.check(
        "P2P kanalı veri taşırken alıcı süreci öldürüldü",
        "doğrudan ilerleme ≥ 8 parça, edge'de parça yok",
        direct_seen,
        direct_seen,
    );
    let sent = tokio::time::timeout(Duration::from_secs(300), task)
        .await
        .map_err(|_| "gönderim zaman aşımı".to_string())?
        .map_err(|e| e.to_string())?;
    let v = sent.ctx("gönder")?;
    let id = v.transfer_id;
    let events = log.lock().unwrap().clone();
    let fallback = events
        .iter()
        .find(|e| e.contains("RouteFallback") && e.contains(&id.to_string()))
        .cloned();
    rep.check(
        "yedek yola geçiş (RouteFallback)",
        "PROGRESS_TIMEOUT veya CONNECT_FAILED",
        format!("{fallback:?}"),
        fallback.is_some(),
    );
    rep.eq("gönderim sonrası durum (TCP ile kuyrukta)", "QUEUED", v.state.as_str());
    rep.eq("rota", Route::Tcp, v.route);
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
        Duration::from_secs(600),
    )?;
    let out = b.result.clone()?;
    rep.eq(
        "aynı transferId ile alındı",
        ids.clone(),
        out["transferId"].as_str().unwrap_or("").to_string(),
    );
    let path = std::path::PathBuf::from(out["path"].as_str().unwrap_or(""));
    rep.file_proof("kesik P2P → TCP 100 MB", &src, &path)?;
    let receipts = sql(
        &w.edge.db(),
        &format!("SELECT count(*) FROM receipts WHERE transfer_id='{id}'"),
    )?;
    rep.eq("tek makbuz", "1", receipts.as_str());
    let st = alice.status(id).await.ctx("durum")?;
    rep.eq("son durum", "DELIVERED", st.state.as_str());
    copy_evidence(&w, rep);
    rep.steps.extend(
        events
            .iter()
            .filter(|e| e.contains("RouteFallback") || e.contains("DirectPath"))
            .cloned(),
    );
    rep.notes.push(LOOPBACK_NOTE.into());
    rep.notes.push("Kesme yöntemi 1: alıcı süreci P2P aktarım sırasında SIGKILL ile öldürüldü; gönderen ACK alamayınca yedek yola geçti.".into());
    t05b_sender_drop(rep, &w, &c, &d).await?;
    rep.partial = Some("aynı makinede loopback; iki gerçek cihaz/LAN değil".into());
    Ok(())
}

fn has_final(lines: &[Value]) -> bool {
    lines.iter().any(|e| e["outcome"] != "CHANNEL_OPEN")
}

fn same_pair(a: &Value, b: &Value) -> bool {
    ["localIp", "localPort", "remoteIp", "remotePort"]
        .iter()
        .all(|k| a[k] == b[k])
}

/// T05B arm 2: the sender drops its own channel (test hook `test_drop_own_channel_after`, set
/// only by this driver) after 8 acknowledged chunks; it falls back to TCP with the same
/// transferId. The selected pair is on record from the moment the channel opened, on both ends,
/// and the two ends saw the mirror of the same pair (no mixed evidence).
async fn t05b_sender_drop(rep: &mut CaseReport, w: &World, c: &str, d: &str) -> R<()> {
    let mut watch = Running::start(
        &w.exe,
        &[
            "watch",
            "--clients",
            c,
            "--profile",
            "bob",
            "--dest",
            d,
            "--p2p-loopback",
        ],
    )?;
    let on = wait_online(w).await;
    rep.check("kol 2: bob yeniden çevrimiçi", "true", on, on);
    let log: Log = Arc::new(Mutex::new(vec![]));
    let alice = w
        .guide("alice", Some(log.clone()))
        .await?
        .with_p2p(guide_client::p2p::P2pConfig {
            allow_loopback: true,
            test_drop_own_channel_after: Some(8),
            ..Default::default()
        });
    let to = alice
        .resolve_recipient(&w.bob.device_id.to_string())
        .await
        .ctx("alıcı")?;
    let src = w.dir("src")?.join("gonderen-kesti-40MB.bin");
    write_synthetic(&src, 52, 40_000_000)?;
    let v = tokio::time::timeout(
        Duration::from_secs(300),
        alice.send_file(&to, crate::cases::TRUST_NEW, &src),
    )
    .await
    .map_err(|_| "kol 2 gönderim zaman aşımı".to_string())?
    .ctx("kol 2 gönder")?;
    let id = v.transfer_id;
    let events = log.lock().unwrap().clone();
    let fallback = events
        .iter()
        .find(|e| e.contains("RouteFallback") && e.contains(&id.to_string()))
        .cloned();
    rep.check(
        "kol 2: gönderen kendi kanalını düşürdü → yedek yol",
        "RouteFallback",
        format!("{fallback:?}"),
        fallback.is_some(),
    );
    rep.eq("kol 2: rota", Route::Tcp, v.route);
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut st = alice.status(id).await.ctx("durum")?;
    while st.state != TransferState::Delivered && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(500)).await;
        st = alice.status(id).await.ctx("durum")?;
    }
    if st.state != TransferState::Delivered {
        let ids = id.to_string();
        let b = run_agent(
            &w.exe,
            &["receive", "--clients", c, "--profile", "bob", "--id", &ids, "--dest", d],
            Duration::from_secs(600),
        )?;
        b.result.clone()?;
        st = alice.status(id).await.ctx("durum")?;
    }
    rep.eq("kol 2: son durum (aynı transferId)", "DELIVERED", st.state.as_str());
    let receipts = sql(
        &w.edge.db(),
        &format!("SELECT count(*) FROM receipts WHERE transfer_id='{id}'"),
    )?;
    rep.eq("kol 2: tek makbuz", "1", receipts.as_str());
    let file = list_files(Path::new(d))
        .into_iter()
        .map(|f| Path::new(d).join(f))
        .find(|p| crate::util::sha256_file(p).ok() == crate::util::sha256_file(&src).ok());
    rep.check(
        "kol 2: alınan dosya SHA-256 eşit",
        "var",
        format!("{file:?}"),
        file.is_some(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline
        && evidence_lines(w, "bob", id)
            .iter()
            .all(|e| e["outcome"] != "CHANNEL_OPEN")
    {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    watch.kill();
    let a = evidence_lines(w, "alice", id);
    let b = evidence_lines(w, "bob", id);
    let a_open = a
        .iter()
        .find(|e| e["outcome"] == "CHANNEL_OPEN")
        .cloned()
        .unwrap_or(Value::Null);
    let a_last = a
        .iter()
        .rev()
        .find(|e| e["outcome"] != "CHANNEL_OPEN")
        .cloned()
        .unwrap_or(Value::Null);
    let b_open = b
        .iter()
        .find(|e| e["outcome"] == "CHANNEL_OPEN")
        .cloned()
        .unwrap_or(Value::Null);
    rep.check(
        "kol 2: gönderenin çifti kopmadan önce kaydedildi",
        "CHANNEL_OPEN satırı, son satırla aynı çift",
        format!("açılış={a_open} son={}", a_last["outcome"]),
        !a_open.is_null() && same_pair(&a_open, &a_last),
    );
    let mirror = !b_open.is_null()
        && a_open["localIp"] == b_open["remoteIp"]
        && a_open["localPort"] == b_open["remotePort"]
        && a_open["remoteIp"] == b_open["localIp"]
        && a_open["remotePort"] == b_open["localPort"];
    rep.check(
        "kol 2: iki uçta aynı çift (karışık çift yok)",
        "gönderen yerel = alıcı uzak ve tersi",
        format!(
            "{}:{} ↔ {}:{} / {}:{} ↔ {}:{}",
            a_open["localIp"],
            a_open["localPort"],
            a_open["remoteIp"],
            a_open["remotePort"],
            b_open["localIp"],
            b_open["localPort"],
            b_open["remoteIp"],
            b_open["remotePort"]
        ),
        mirror,
    );
    rep.notes.push("Kesme yöntemi 2: gönderen kendi bağlantısını test kancasıyla (P2pConfig::test_drop_own_channel_after, yalnız sürücü ayarlar; `guide` CLI ve masaüstü ayarlamaz) 8 onaylı parçadan sonra kapattı.".into());
    copy_evidence(w, rep);
    Ok(())
}
