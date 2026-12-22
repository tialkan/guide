//! `field t17`: H1 offline groups on the remote edge with a REAL clock. All sends are made while
//! the edge TTL is set to 300 s (minimum), then the original TTL is restored at once (existing
//! transfers keep their TTL). Groups: returns within TTL and accepts, never returns, rejects.
//!
//! field t17 --edge --ca --admin-cert --admin-key --admin-password-file --clients D --out DIR
//!           --sender t17s --returner t17a --never t17n --rejecter t17r --counts 8,6,6

use std::path::PathBuf;
use std::time::{Duration, Instant};

use guide_contracts::TransferState;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{Admin, Ctx, R, Remote, TRUST, arg, now_rfc3339, open, sha256_file, write_synthetic};

pub async fn run(args: &[String]) -> R<()> {
    let r = Remote::from_args(args)?;
    let clients = PathBuf::from(arg(args, "--clients")?);
    let out = PathBuf::from(arg(args, "--out")?);
    std::fs::create_dir_all(out.join("src")).ctx("out")?;
    let counts: Vec<usize> = arg(args, "--counts")?.split(',').map(|s| s.parse().unwrap()).collect();
    let groups = [
        ("RETURNS_ACCEPTS", arg(args, "--returner")?),
        ("NEVER_RETURNS", arg(args, "--never")?),
        ("REJECTS", arg(args, "--rejecter")?),
    ];
    let mut log = vec![];
    let admin = Admin::login(&r).await?;
    let before = admin.expect(reqwest::Method::GET, "/admin/settings", None, 200).await?;
    let orig_ttl = before["ttlSecs"].as_i64().ok_or("ttlSecs yok")?;
    let patched = admin
        .expect(
            reqwest::Method::PATCH,
            "/admin/settings",
            Some(json!({"expectedVersion": before["version"], "ttlSecs": 300})),
            200,
        )
        .await?;
    log.push(
        json!({"at": now_rfc3339(), "step": "TTL 300 sn yapıldı", "from": orig_ttl, "version": patched["version"]}),
    );
    let mut sent: Vec<(String, String, Uuid, PathBuf, String)> = vec![];
    let mut send_errors = vec![];
    let sending = async {
        let sender = open(&clients, &arg(args, "--sender")?).await?;
        let mut seed = 1700u64;
        for ((g, user), n) in groups.iter().zip(&counts) {
            let mut rg = open(&clients, user).await?;
            let dev = rg.whoami().await.ctx("whoami")?.device_id.ok_or("cihaz yok")?;
            let to = sender.resolve_recipient(&dev.to_string()).await.ctx("alıcı")?;
            for _ in 0..*n {
                seed += 1;
                let src = out.join("src").join(format!("t17-{seed}.bin"));
                write_synthetic(&src, seed, 1_000_000 + seed % 7 * 4096)?;
                match sender.send_file(&to, TRUST, &src).await {
                    Ok(v) => sent.push((
                        g.to_string(),
                        user.clone(),
                        v.transfer_id,
                        src.clone(),
                        format!("{}|{}|{:?}|{}", v.state.as_str(), v.expires_at, v.route, v.created_at),
                    )),
                    Err(e) => send_errors.push(json!({"group": g, "error": e.to_string()})),
                }
            }
        }
        R::Ok(sender)
    }
    .await;
    // Restore immediately, also after an error (bench/soak must never see TTL 300).
    let cur = admin.expect(reqwest::Method::GET, "/admin/settings", None, 200).await?;
    let restored = admin
        .expect(
            reqwest::Method::PATCH,
            "/admin/settings",
            Some(json!({"expectedVersion": cur["version"], "ttlSecs": orig_ttl})),
            200,
        )
        .await?;
    log.push(json!({"at": now_rfc3339(), "step": "TTL geri yüklendi", "ttlSecs": restored["ttlSecs"]}));
    let sender = sending?;

    tokio::time::sleep(Duration::from_secs(45)).await;
    let mut outcome: Vec<Value> = vec![];
    for (g, user, id, src, info) in &sent {
        let rg = open(&clients, user).await?;
        let (act, res) = match g.as_str() {
            "RETURNS_ACCEPTS" => {
                let d = out.join("recv").join(user);
                std::fs::create_dir_all(&d).ctx("recv")?;
                match rg.receive(*id, &d).await {
                    Ok(o) => {
                        let eq = sha256_file(&o.path)? == sha256_file(src)?;
                        (
                            "receive",
                            json!({"receiptSent": o.receipt_sent, "sha256Equal": eq, "at": now_rfc3339()}),
                        )
                    }
                    Err(e) => ("receive", json!({"error": e.to_string()})),
                }
            }
            "REJECTS" => match rg.reject(*id).await {
                Ok(v) => ("reject", json!({"state": v.state.as_str(), "at": now_rfc3339()})),
                Err(e) => ("reject", json!({"error": e.to_string()})),
            },
            _ => ("none", json!({})),
        };
        outcome.push(json!({"group": g, "recipient": user, "transferId": id, "sentInfo": info, "action": act, "actionResult": res}));
    }
    // Wait for the never-returning group to expire (real clock) and be cleaned.
    let deadline = Instant::now() + Duration::from_secs(1200);
    loop {
        let mut all = true;
        for o in outcome.iter_mut().filter(|o| o["group"] == "NEVER_RETURNS") {
            let id: Uuid = o["transferId"].as_str().unwrap().parse().unwrap();
            if let Ok(t) = sender.status(id).await {
                if t.state == TransferState::Expired && o["expiredSeenAt"].is_null() {
                    o["expiredSeenAt"] = json!(now_rfc3339());
                }
                o["finalState"] = json!(t.state.as_str());
                o["expiresAt"] = json!(t.expires_at);
                all &= t.state == TransferState::Expired;
            }
        }
        if all || Instant::now() > deadline {
            break;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    for o in outcome.iter_mut() {
        let id: Uuid = o["transferId"].as_str().unwrap().parse().unwrap();
        if let Ok(t) = sender.status(id).await {
            o["finalState"] = json!(t.state.as_str());
            o["expiresAt"] = json!(t.expires_at);
        }
    }
    let _ = std::fs::remove_dir_all(out.join("src"));
    let _ = std::fs::remove_dir_all(out.join("recv"));
    let v = json!({"log": log, "sendErrors": send_errors, "transfers": outcome, "finishedAt": now_rfc3339()});
    std::fs::write(out.join("t17-raw.json"), serde_json::to_string_pretty(&v).unwrap()).ctx("yaz")?;
    println!(
        "RESULT {}",
        json!({"out": out, "sent": sent.len(), "sendErrors": send_errors.len()})
    );
    Ok(())
}
