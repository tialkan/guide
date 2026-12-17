//! ADR 0003 messaging acceptance (M01–M06) against the real edge process with two to four
//! client devices driven through `guide-client` (each device its own profile and key store).

use std::path::Path;
use std::time::{Duration, Instant};

use guide_client::Guide;
use guide_contracts::{MessageHeader, MessagePlain, PROTOCOL_VERSION, SealedMessage};
use serde_json::json;
use uuid::Uuid;

use crate::cases::{World, world};
use crate::evidence::CaseReport;
use crate::member::{self, Member};
use crate::util::sql;
use crate::{Ctx, R};

/// Send as the user who has compared and accepted first-seen device fingerprints (TOFU).
pub async fn send_text(g: &Guide, conv: Uuid, text: &str) -> R<Uuid> {
    let pending = g.conversation_trust(conv).await.ctx("güven")?;
    let approvals: Vec<(Uuid, String)> = pending
        .into_iter()
        .map(|p| (p.entry.device_id, p.entry.fingerprint))
        .collect();
    Ok(g.send_message(conv, text, None, vec![], &approvals)
        .await
        .ctx("mesaj gönder")?
        .message_id)
}

async fn texts(g: &Guide, conv: Uuid) -> R<Vec<String>> {
    g.sync_messages().await.ctx("eşitle")?;
    Ok(g.conversation_messages(conv)
        .ctx("yerel mesajlar")?
        .into_iter()
        .map(|m| m.text)
        .collect())
}

async fn logged_in(w: &World, profile: &str, m: &Member) -> R<Guide> {
    let mut g = w.guide(profile, None).await?;
    g.login(&m.name, &m.password).await.ctx("giriş")?;
    Ok(g)
}

fn delivery_rows(w: &World, msg: Uuid) -> R<String> {
    sql(
        &w.edge.db(),
        &format!(
            "SELECT device_id || ':' || (acked_at IS NOT NULL) FROM message_deliveries WHERE message_id='{msg}' ORDER BY device_id"
        ),
    )
}

pub async fn run(case: &str, rep: &mut CaseReport, exe: &Path) -> R<()> {
    if case == "M05" {
        return m05_with_clock(rep, exe).await;
    }
    let mut w = world(case, rep, exe).await?;
    match case {
        "M01" => m01(rep, &mut w).await,
        "M02" => m02(rep, &mut w).await,
        "M03" => m03(rep, &mut w).await,
        "M04" => m04(rep, &mut w).await,
        "M06" => m06(rep, &mut w).await,
        _ => Err(format!("bilinmeyen {case}")),
    }
}

async fn m01(rep: &mut CaseReport, w: &mut World) -> R<()> {
    let alice = logged_in(w, "alice", &w.alice).await?;
    let bob = logged_in(w, "bob", &w.bob).await?;
    let conv = alice
        .create_direct(w.bob.user_id.parse().ctx("uuid")?)
        .await
        .ctx("DIRECT")?
        .conversation_id;
    let again = bob
        .create_direct(w.alice.user_id.parse().ctx("uuid")?)
        .await
        .ctx("DIRECT")?
        .conversation_id;
    rep.eq("DIRECT çift başına tek", conv, again);

    // Online: bob's socket is open and gets a content-free hint.
    let token = bob.api.access_token().await.ctx("token")?;
    let mut ws = guide_client::ws::connect(&bob.config.edge_url, bob.tls_config(), &token)
        .await
        .ctx("ws")?;
    guide_client::ws::send_event(&mut ws, &guide_client::ws::presence_ready())
        .await
        .ctx("presence")?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let first = send_text(&alice, conv, "Merhaba Bob — çevrimiçi").await?;
    let mut hint = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while hint.is_none() && Instant::now() < deadline {
        if let Ok(Ok(Some(ev))) =
            tokio::time::timeout(Duration::from_secs(1), guide_client::ws::next_event(&mut ws)).await
            && ev.kind == "message.new"
        {
            hint = Some(ev);
        }
    }
    let hint_ok = hint.as_ref().is_some_and(|e| {
        e.payload["messageId"] == first.to_string()
            && e.payload.get("sealed").is_none()
            && e.payload.get("text").is_none()
    });
    rep.check(
        "çevrimiçi: WS message.new ipucu, içerik yok",
        "messageId eşleşir, sealed/text yok",
        format!("{:?}", hint.map(|e| e.payload)),
        hint_ok,
    );
    let got = texts(&bob, conv).await?;
    rep.check(
        "çevrimiçi: bob açar",
        "Merhaba Bob — çevrimiçi",
        format!("{got:?}"),
        got.iter().any(|t| t == "Merhaba Bob — çevrimiçi"),
    );
    drop(ws);

    // Offline: bob's process is gone (profile closed); the message waits on the edge.
    drop(bob);
    let second = send_text(&alice, conv, "Çevrimdışıyken gelen").await?;
    let waiting = delivery_rows(w, second)?;
    rep.check(
        "çevrimdışı: edge'de bob cihazı için bekleyen teslim",
        format!("{}:0", w.bob.device_id),
        &waiting,
        waiting.contains(&format!("{}:0", w.bob.device_id)),
    );
    let bob = logged_in(w, "bob", &w.bob).await?;
    let got = texts(&bob, conv).await?;
    rep.check(
        "çevrimdışı: bob yeniden açılınca alır",
        "Çevrimdışıyken gelen",
        format!("{got:?}"),
        got.iter().any(|t| t == "Çevrimdışıyken gelen"),
    );
    let acked = delivery_rows(w, second)?;
    rep.check(
        "bob onayı edge'e yansır",
        format!("{}:1", w.bob.device_id),
        &acked,
        acked.contains(&format!("{}:1", w.bob.device_id)),
    );
    Ok(())
}

async fn m02(rep: &mut CaseReport, w: &mut World) -> R<()> {
    let password = crate::util::random_secret();
    let carol_id = w.admin.create_user("carol", &password).await?;
    let carol = member::enroll_device(
        &mut w.edge,
        &w.admin,
        &w.clients,
        "carol",
        "carol",
        &carol_id,
        &password,
        &mut rep.steps,
    )
    .await?;
    let carol2 = member::enroll_device(
        &mut w.edge,
        &w.admin,
        &w.clients,
        "carol-tablet",
        "carol",
        &carol_id,
        &password,
        &mut rep.steps,
    )
    .await?;
    let alice = logged_in(w, "alice", &w.alice).await?;
    let g = alice
        .create_group(
            "Proje",
            vec![w.bob.user_id.parse().ctx("uuid")?, carol_id.parse().ctx("uuid")?],
        )
        .await
        .ctx("grup")?;
    let devs = alice
        .api
        .conversation_devices(g.conversation_id)
        .await
        .ctx("cihazlar")?;
    rep.eq("grup: 3 üye, 4 cihaz (gönderen dahil)", 4, devs.devices.len());
    let msg = send_text(&alice, g.conversation_id, "Gruba merhaba").await?;
    for (profile, m) in [("bob", &w.bob), ("carol", &carol), ("carol-tablet", &carol2)] {
        let gg = logged_in(w, profile, m).await?;
        let got = texts(&gg, g.conversation_id).await?;
        rep.check(
            &format!("{profile} cihazı açar"),
            "Gruba merhaba",
            format!("{got:?}"),
            got.iter().any(|t| t == "Gruba merhaba"),
        );
    }
    let rows = delivery_rows(w, msg)?;
    let acked = rows.lines().filter(|l| l.ends_with(":1")).count();
    rep.check(
        "edge cihaz başına teslim sayar",
        "alıcı cihaz satırları onaylı (bob, carol×2)",
        &rows,
        acked >= 3,
    );
    Ok(())
}

async fn m03(rep: &mut CaseReport, w: &mut World) -> R<()> {
    let password = crate::util::random_secret();
    let carol_id = w.admin.create_user("carol", &password).await?;
    let carol = member::enroll_device(
        &mut w.edge,
        &w.admin,
        &w.clients,
        "carol",
        "carol",
        &carol_id,
        &password,
        &mut rep.steps,
    )
    .await?;
    let alice = logged_in(w, "alice", &w.alice).await?;
    let carol_uuid: Uuid = carol_id.parse().ctx("uuid")?;
    let g = alice
        .create_group("Ekip", vec![w.bob.user_id.parse().ctx("uuid")?, carol_uuid])
        .await
        .ctx("grup")?;
    send_text(&alice, g.conversation_id, "Carol buradayken").await?;
    let cg = logged_in(w, "carol", &carol).await?;
    let got = texts(&cg, g.conversation_id).await?;
    rep.check(
        "çıkarılmadan önce carol açar",
        "Carol buradayken",
        format!("{got:?}"),
        got.iter().any(|t| t == "Carol buradayken"),
    );
    alice
        .update_members(g.conversation_id, vec![], vec![carol_uuid], None)
        .await
        .ctx("üye çıkar")?;
    let devs = alice
        .api
        .conversation_devices(g.conversation_id)
        .await
        .ctx("cihazlar")?;
    rep.eq(
        "çıkarma sonrası alıcı kümesinde carol cihazı",
        false,
        devs.devices.iter().any(|d| d.device_id == carol.device_id),
    );
    let after = send_text(&alice, g.conversation_id, "Carol çıktıktan sonra").await?;
    let body = sql(&w.edge.db(), &format!("SELECT body FROM messages WHERE id='{after}'"))?;
    rep.check(
        "yeni mesaj gövdesinde carol cihazına sarılmış anahtar yok",
        "carol cihaz kimliği geçmez",
        format!("{} bayt gövde", body.len()),
        !body.is_empty() && !body.contains(&carol.device_id.to_string()),
    );
    let rows = delivery_rows(w, after)?;
    rep.check(
        "edge'de carol için teslim satırı yok",
        "yok",
        &rows,
        !rows.contains(&carol.device_id.to_string()),
    );
    let pending = cg.api.pending_messages().await;
    rep.check(
        "carol bekleyen listesinde yeni mesaj yok",
        "yok",
        format!("{:?}", pending.as_ref().map(|p| p.len())),
        pending.as_ref().is_ok_and(|p| p.iter().all(|m| m.message_id != after)),
    );
    let read = cg.api.messages(g.conversation_id, None, 100).await;
    rep.check(
        "carol konuşmayı artık okuyamaz",
        "ret (403/404)",
        format!("{:?}", read.as_ref().err().and_then(|e| e.status())),
        read.as_ref()
            .err()
            .and_then(|e| e.status())
            .is_some_and(|s| s == 403 || s == 404),
    );
    Ok(())
}

fn sealed_for(
    alice: &Guide,
    keys: &guide_crypto::DeviceKeys,
    me: (Uuid, Uuid),
    conv: Uuid,
    version: u64,
    devices: &[guide_contracts::DirectoryEntry],
    text: &str,
) -> R<SealedMessage> {
    let _ = alice;
    let header = MessageHeader {
        protocol: PROTOCOL_VERSION,
        message_id: Uuid::new_v4(),
        conversation_id: conv,
        conversation_version: version,
        sender_user_id: me.0,
        sender_device_id: me.1,
        sender_key_version: 1,
        sent_at: crate::util::now_rfc3339(),
    };
    let rk: Vec<guide_crypto::message::RecipientKey> = devices
        .iter()
        .map(|d| guide_crypto::message::RecipientKey {
            device_id: d.device_id,
            key_version: d.key_version,
            wrap_public_key: d.wrap_public_key.clone(),
        })
        .collect();
    guide_crypto::message::seal_message(
        header,
        &MessagePlain {
            text: text.into(),
            reply_to: None,
            transfer_ids: vec![],
        },
        &rk,
        keys,
    )
    .map_err(|e| e.to_string())
}

async fn m04(rep: &mut CaseReport, w: &mut World) -> R<()> {
    let alice = logged_in(w, "alice", &w.alice).await?;
    let conv = alice
        .create_direct(w.bob.user_id.parse().ctx("uuid")?)
        .await
        .ctx("DIRECT")?
        .conversation_id;
    let set = alice.api.conversation_devices(conv).await.ctx("cihazlar")?;
    let store = member::store_for(&w.clients, "alice")?;
    let keys = guide_crypto::DeviceKeys::from_pkcs8_bundle(
        &store
            .get(guide_client::keystore::ITEM_DEVICE_KEYS)
            .map_err(|e| e.to_string())?
            .ok_or("anahtar yok")?,
    )
    .map_err(|e| e.to_string())?;
    let me = (w.alice.user_id.parse().ctx("uuid")?, w.alice.device_id);
    let code = |r: guide_client::Result<guide_contracts::MessageView>| match r {
        Ok(_) => "201".to_string(),
        Err(e) => format!("{} {}", e.status().unwrap_or(0), e.code()),
    };
    let mut bad_sig = sealed_for(&alice, &keys, me, conv, set.version, &set.devices, "imza")?;
    bad_sig.signature = sealed_for(&alice, &keys, me, conv, set.version, &set.devices, "başka")?.signature;
    let c = code(alice.api.post_message(conv, &bad_sig).await);
    rep.check(
        "bozuk imza reddi",
        "422 message_invalid",
        &c,
        c == "422 message_invalid",
    );
    let mut bad_hash = sealed_for(&alice, &keys, me, conv, set.version, &set.devices, "özet")?;
    bad_hash.body.nonce = sealed_for(&alice, &keys, me, conv, set.version, &set.devices, "x")?
        .body
        .nonce;
    let c = code(alice.api.post_message(conv, &bad_hash).await);
    rep.check("bozuk özet reddi", "422", &c, c.starts_with("422"));
    let only_me: Vec<_> = set
        .devices
        .iter()
        .filter(|d| d.device_id == w.alice.device_id)
        .cloned()
        .collect();
    let c = code(
        alice
            .api
            .post_message(
                conv,
                &sealed_for(&alice, &keys, me, conv, set.version, &only_me, "eksik")?,
            )
            .await,
    );
    rep.check("eksik alıcı kümesi reddi", "409", &c, c.starts_with("409"));
    let n = sql(&w.edge.db(), "SELECT count(*) FROM messages")?;
    rep.eq("reddedilenlerden hiçbiri saklanmadı", "0", n.as_str());
    let ok = code(
        alice
            .api
            .post_message(
                conv,
                &sealed_for(&alice, &keys, me, conv, set.version, &set.devices, "geçerli")?,
            )
            .await,
    );
    rep.eq("aynı yolla geçerli mesaj kabul (denetim kanıtı)", "201".to_string(), ok);
    Ok(())
}

/// M05 runs on the `test-clock` edge so the TTL arm can move the edge's clock past the message TTL.
async fn m05_with_clock(rep: &mut CaseReport, exe: &Path) -> R<()> {
    let bin = crate::edge::edge_binary_test_clock()?;
    let clock = crate::disk::scratch_root().join(format!("m05-clock-{}", std::process::id()));
    std::fs::write(&clock, "0\n").ctx("saat")?;
    let clock_s = clock.display().to_string();
    let mut w = crate::cases::world_with("M05", rep, exe, Some(bin), "2g", |e| {
        e.extra_env.push(("GUIDE_TEST_CLOCK".into(), clock_s.clone()))
    })
    .await?;
    let result = m05(rep, &mut w, &clock).await;
    let _ = std::fs::remove_file(&clock);
    result
}

async fn m05(rep: &mut CaseReport, w: &mut World, clock: &Path) -> R<()> {
    let alice = logged_in(w, "alice", &w.alice).await?;
    let bob = logged_in(w, "bob", &w.bob).await?;
    let conv = alice
        .create_direct(w.bob.user_id.parse().ctx("uuid")?)
        .await
        .ctx("DIRECT")?
        .conversation_id;
    let read = send_text(&alice, conv, "okunacak").await?;
    let unread_by_alice_only = send_text(&alice, conv, "ikinci").await?;
    let _ = unread_by_alice_only;
    texts(&bob, conv).await?;
    texts(&alice, conv).await?;
    let rows = delivery_rows(w, read)?;
    rep.check(
        "tüm cihazlar onayladı",
        "her satır :1",
        &rows,
        !rows.is_empty() && rows.lines().all(|l| l.ends_with(":1")),
    );
    // The serve process's cleanup worker (30 s tick) purges fully acknowledged bodies.
    let (db, id) = (w.edge.db(), read);
    let deadline = Instant::now() + Duration::from_secs(100);
    let mut body = String::from("?");
    while Instant::now() < deadline {
        body = sql(
            &db,
            &format!(
                "SELECT ifnull(length(body),'NULL') || '|' || ifnull(purge_reason,'') FROM messages WHERE id='{id}'"
            ),
        )?;
        if body.starts_with("NULL") {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    rep.check(
        "tam onay sonrası edge gövdesi silindi (işçi)",
        "NULL|<neden>",
        &body,
        body.starts_with("NULL"),
    );
    let disp = sql(
        &db,
        "SELECT count(*) FROM disposal_records WHERE subject_kind='message' AND physical_verified=1",
    )?;
    rep.check(
        "mesaj imha kaydı (physical_verified=1)",
        "≥ 1",
        &disp,
        disp.parse::<i64>().unwrap_or(0) >= 1,
    );
    let audit = sql(&db, "SELECT count(*) FROM audit_events WHERE type='message.purged'")?;
    rep.check(
        "denetimde message.purged",
        "≥ 1",
        &audit,
        audit.parse::<i64>().unwrap_or(0) >= 1,
    );

    // TTL arm: message TTL 1 day (the minimum), an unread message, then the edge clock (test-clock
    // build) moves past its expiry; the serve worker purges the body and writes a disposal record.
    let settings = w
        .admin
        .expect(reqwest::Method::GET, "/admin/settings", None, 200)
        .await?;
    let version = settings["version"].as_i64().unwrap_or(1);
    w.admin
        .expect(
            reqwest::Method::PATCH,
            "/admin/settings",
            Some(json!({"expectedVersion": version, "messageTtlSecs": 86400})),
            200,
        )
        .await?;
    let unread = send_text(&alice, conv, "kimse okumayacak").await?;
    let expires = sql(
        &db,
        &format!("SELECT expires_at - received_at FROM messages WHERE id='{unread}'"),
    )?;
    rep.eq("okunmamış mesajın TTL'i (ms)", "86400000", expires.as_str());
    let before = sql(
        &db,
        &format!("SELECT ifnull(length(body),'NULL') FROM messages WHERE id='{unread}'"),
    )?;
    rep.check("TTL dolmadan gövde duruyor", "uzunluk > 0", &before, before != "NULL");
    std::fs::write(clock, format!("{}\n", 86_400_000i64 + 120_000)).ctx("saat")?;
    let deadline = Instant::now() + Duration::from_secs(100);
    let mut body = String::from("?");
    while Instant::now() < deadline {
        body = sql(
            &db,
            &format!(
                "SELECT ifnull(length(body),'NULL') || '|' || ifnull(purge_reason,'') FROM messages WHERE id='{unread}'"
            ),
        )?;
        if body.starts_with("NULL") {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    rep.check(
        "TTL dolunca okunmamış mesajın gövdesi silindi (işçi, test saati +24 sa 2 dk)",
        "NULL|<neden>",
        &body,
        body.starts_with("NULL"),
    );
    let disp = sql(
        &db,
        "SELECT count(*) FROM disposal_records WHERE subject_kind='message' AND physical_verified=1",
    )?;
    rep.check(
        "TTL sonrası mesaj imha kayıtları (tam onay + TTL)",
        "≥ 2",
        &disp,
        disp.parse::<i64>().unwrap_or(0) >= 2,
    );
    let audit = sql(&db, "SELECT count(*) FROM audit_events WHERE type='message.purged'")?;
    rep.check(
        "denetimde iki message.purged",
        "≥ 2",
        &audit,
        audit.parse::<i64>().unwrap_or(0) >= 2,
    );
    std::fs::write(clock, "0\n").ctx("saat")?;
    rep.notes
        .push("TTL kolu test-clock edge ikilisiyle (ayrı hedef dizini) koşar; saat ofseti dosyadan okunur.".into());
    Ok(())
}

async fn m06(rep: &mut CaseReport, w: &mut World) -> R<()> {
    let alice = logged_in(w, "alice", &w.alice).await?;
    let g = alice
        .create_group("Gizli-Başlık-XYZ", vec![w.bob.user_id.parse().ctx("uuid")?])
        .await
        .ctx("grup")?;
    let msg = send_text(&alice, g.conversation_id, "İçerik-ABC").await?;
    let id = g.conversation_id;
    for path in [
        format!("/conversations/{id}"),
        format!("/conversations/{id}/messages"),
        "/messages/pending".to_string(),
    ] {
        let r = w.admin.call(reqwest::Method::GET, &path, None).await?;
        rep.check(&format!("yönetici GET {path}"), "403", r.status, r.status == 403);
    }
    let events = sql(&w.edge.db(), "SELECT event FROM audit_events")?;
    rep.check(
        "denetim kayıtlarında başlık/içerik yok",
        "yok",
        format!("{} bayt", events.len()),
        !events.contains("Gizli-Başlık-XYZ") && !events.contains("İçerik-ABC"),
    );
    let audit = w.admin.call(reqwest::Method::GET, "/admin/audit", None).await?;
    let dash = w.admin.call(reqwest::Method::GET, "/admin/dashboard", None).await?;
    let text = format!("{}{}", audit.body, dash.body);
    rep.check(
        "panel denetim görünümü ve gösterge içerik göstermez",
        "yok",
        format!("{} {}", audit.status, dash.status),
        audit.status == 200 && !text.contains("Gizli-Başlık-XYZ") && !text.contains("İçerik-ABC"),
    );
    let body = sql(&w.edge.db(), &format!("SELECT body FROM messages WHERE id='{msg}'"))?;
    rep.check(
        "edge veritabanında düz metin yok (yalnız şifreli gövde)",
        "İçerik-ABC geçmez",
        format!("{} bayt", body.len()),
        !body.is_empty() && !body.contains("İçerik-ABC"),
    );
    let _ = json!({});
    Ok(())
}
