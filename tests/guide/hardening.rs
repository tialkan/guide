//! Edge hardening: findings F-02 … F-11, F-13, F-22, F-25 and the T07 hooks.

use futures_util::SinkExt;
use guide_contracts::{ChallengeView, RECEIPT_KIND, ReceiptBody, TransferState, TransferView};
use laravel::testing::prelude::*;
use serde_json::json;
use tokio_tungstenite::tungstenite::Message;

use crate::support::{Member, PASSWORD, World, migrate};
use crate::transfers::{create, next_of, plain, seal, show, upload, ws_connect};

fn node() -> Application {
    app::testing::node()
}

fn receipt_for(
    member: &Member,
    keys: &guide_crypto::DeviceKeys,
    t: &TransferView,
    envelope_hash: &str,
) -> guide_contracts::Receipt {
    let _ = member;
    guide_crypto::sign_receipt(
        keys,
        ReceiptBody {
            kind: RECEIPT_KIND.into(),
            transfer_id: t.transfer_id,
            envelope_hash: envelope_hash.into(),
            recipient_device_id: t.recipient_device_id,
            saved_at: "2026-12-16T12:00:00Z".into(),
            result: "saved".into(),
        },
    )
    .unwrap()
}

async fn ready(
    world: &World,
    member: &Member,
) -> tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let mut ws = ws_connect(&world.node, member).await;
    let ready = json!({"v": 1, "eventId": uuid::Uuid::new_v4(), "type": "presence.ready", "payload": {}});
    ws.send(Message::Text(ready.to_string().into())).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    ws
}

/// F-04: lockout counts per (username, certificate+address); a known account and an unknown
/// name answer identically; another source is not locked out.
#[laravel::test(app = node)]
async fn login_lockout_is_per_source_and_uniform(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let device = world.node.client(Some(&alice.identity));
    for name in ["alice", "nobody-here"] {
        for _ in 0..5 {
            let r = device
                .post(
                    "/api/v1/auth/login",
                    json!({"username": name, "password": "wrong-password-1"}),
                )
                .await;
            r.expect(401);
            assert_eq!(r.code(), "invalid_credentials");
        }
        let locked = device
            .post("/api/v1/auth/login", json!({"username": name, "password": PASSWORD}))
            .await;
        locked.expect(429);
    }
    // Another certificate: the password is checked normally (no device bound → 403, not 429).
    let other = world.pki.identity("someone-else");
    let elsewhere = world
        .node
        .client(Some(&other))
        .post("/api/v1/auth/login", json!({"username": "alice", "password": PASSWORD}))
        .await;
    elsewhere.expect(403);
    assert_eq!(elsewhere.code(), "device_not_allowed");
    let denied =
        laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE type = 'auth.login' AND event LIKE '%denied%'")
            .scalar::<i64>()
            .await
            .unwrap()
            .unwrap();
    assert!(
        denied >= 12,
        "unknown-name and locked attempts are audited too ({denied})"
    );
    let raw = laravel::db::query!("SELECT COUNT(*) FROM login_failures WHERE source_hash LIKE '%127.0.0.1%'")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(raw, Some(0), "no raw address is stored");
}

/// F-05: the private default applies when nothing is configured; a policy change reaches an
/// open socket at once; the console recovery command restores access.
#[laravel::test(app = node)]
async fn cidr_default_socket_recheck_and_console_recovery(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let defaults = app::services::auth::default_cidrs();
    assert!(
        defaults
            .iter()
            .any(|n| n.contains(&"127.0.0.1".parse::<std::net::IpAddr>().unwrap()))
    );
    assert!(
        !defaults
            .iter()
            .any(|n| n.contains(&"8.8.8.8".parse::<std::net::IpAddr>().unwrap())),
        "empty list is not 'any'"
    );
    let mut ws = ready(&world, &alice).await;
    world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": 1, "allowedCidrs": ["10.0.0.0/8"]}),
        )
        .await
        .expect(200);
    let revoked = next_of(&mut ws, "session.revoked").await;
    assert_eq!(revoked["payload"]["reason"], "POLICY");
    world.admin.get("/api/v1/me").await.expect(403);
    app.command("admin:recover-network").await.assert_successful();
    world.admin.get("/api/v1/me").await.expect(200);
    let recovered = laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE type = 'admin.network.recover'")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(recovered, Some(1));
    let changed = laravel::db::query!("SELECT event FROM audit_events WHERE type = 'admin.settings.update'")
        .scalar::<String>()
        .await
        .unwrap()
        .unwrap();
    assert!(
        changed.contains("allowedCidrs"),
        "settings events name the changed fields: {changed}"
    );
}

/// F-13: NEGOTIATING ends after 10 s and DIRECT after 15 s without permit renewal; both move to
/// UPLOADING/TCP with a new version, and the old negotiation is closed on the signaling channel.
#[laravel::test(app = node)]
async fn negotiation_and_stall_timers_fall_back_to_tcp(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let _bob_ws = ready(&world, &bob).await;
    let mut alice_ws = ready(&world, &alice).await;
    app.freeze_time();

    let t = create(&alice, &bob, 1000).await;
    let sealed = seal(&t, &alice, &bob, &plain(1000));
    let pinned: TransferView = serde_json::from_slice(
        &alice
            .client
            .put_json(
                &format!("/api/v1/transfers/{}/envelope", t.transfer_id),
                &sealed.envelope,
            )
            .await
            .expect(200)
            .body,
    )
    .unwrap();
    assert_eq!(pinned.state, TransferState::Negotiating);
    app.travel(9.seconds());
    assert_eq!(app::transfers::enforce_route_timers().await.unwrap(), 0);
    app.travel(1.seconds());
    assert_eq!(app::transfers::enforce_route_timers().await.unwrap(), 1);
    let after = show(&alice, t.transfer_id).await;
    assert_eq!(
        (after.state, after.route, after.reason.as_deref()),
        (
            TransferState::Uploading,
            guide_contracts::Route::Tcp,
            Some("CONNECT_FAILED")
        )
    );
    assert_eq!(after.version, pinned.version + 1);
    let offer = json!({"v": 1, "eventId": uuid::Uuid::new_v4(), "type": "rtc.offer", "transferId": t.transfer_id, "payload": {"negotiationId": uuid::Uuid::new_v4(), "data": "sdp"}});
    alice_ws.send(Message::Text(offer.to_string().into())).await.unwrap();
    assert_eq!(
        next_of(&mut alice_ws, "error").await["payload"]["code"],
        "stale_negotiation"
    );

    // DIRECT: renewals every few seconds keep it alive, silence for 15 s ends it.
    let t = create(&alice, &bob, 1000).await;
    let sealed = seal(&t, &alice, &bob, &plain(1000));
    let pinned: TransferView = serde_json::from_slice(
        &alice
            .client
            .put_json(
                &format!("/api/v1/transfers/{}/envelope", t.transfer_id),
                &sealed.envelope,
            )
            .await
            .expect(200)
            .body,
    )
    .unwrap();
    let id = t.transfer_id;
    let lease = alice
        .client
        .post(
            &format!("/api/v1/transfers/{id}/lease"),
            json!({"kind": "direct", "expectedVersion": pinned.version}),
        )
        .await
        .expect(200)
        .json();
    let direct = alice
        .client
        .post(
            &format!("/api/v1/transfers/{id}/route"),
            json!({"expectedVersion": pinned.version, "reason": "DIRECT_READY"}),
        )
        .await
        .expect(200)
        .json();
    assert_eq!(direct["state"], "DIRECT");
    app.travel(10.seconds());
    alice
        .client
        .post(
            &format!("/api/v1/transfers/{id}/lease"),
            json!({"kind": "direct", "expectedVersion": direct["version"], "leaseId": lease["leaseId"]}),
        )
        .await
        .expect(200);
    app.travel(10.seconds());
    assert_eq!(
        show(&alice, id).await.state,
        TransferState::Direct,
        "renewed 10 s ago: still progressing"
    );
    app.travel(5.seconds());
    let stalled = show(&alice, id).await;
    assert_eq!(
        (stalled.state, stalled.reason.as_deref()),
        (TransferState::Uploading, Some("PROGRESS_TIMEOUT"))
    );
    app.travel_back();
}

/// Client-side verification failure is reported with `reason`: FAILED without a fallback;
/// the plain reject body still works. Terminal envelopes are 410 (section 7).
#[laravel::test(app = node)]
async fn reject_reason_and_terminal_envelope_is_gone(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let t = create(&alice, &bob, 100).await;
    let sealed = seal(&t, &alice, &bob, &plain(100));
    let queued = upload(&alice, &t, &sealed).await;
    let id = t.transfer_id;
    let bad = bob
        .client
        .post(
            &format!("/api/v1/transfers/{id}/reject"),
            json!({"expectedVersion": queued.version, "reason": "NOT_A_REASON"}),
        )
        .await;
    bad.expect(400);
    let failed = bob
        .client
        .post(
            &format!("/api/v1/transfers/{id}/reject"),
            json!({"expectedVersion": queued.version, "reason": "INTEGRITY_FAILED"}),
        )
        .await;
    failed.expect(200);
    assert_eq!(
        (failed.json()["state"].as_str(), failed.json()["reason"].as_str()),
        (Some("FAILED"), Some("INTEGRITY_FAILED"))
    );
    let gone = bob.client.get(&format!("/api/v1/transfers/{id}/envelope")).await;
    gone.expect(410);

    let t = create(&alice, &bob, 100).await;
    let sealed = seal(&t, &alice, &bob, &plain(100));
    let queued = upload(&alice, &t, &sealed).await;
    let plain_reject = bob
        .client
        .post(
            &format!("/api/v1/transfers/{}/reject", t.transfer_id),
            json!({"expectedVersion": queued.version}),
        )
        .await;
    plain_reject.expect(200);
    assert_eq!(plain_reject.json()["state"], "REJECTED");
}

/// F-11: a receipt cannot close a transfer that never reached a delivery path.
#[laravel::test(app = node)]
async fn receipt_during_negotiation_is_refused(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let _bob_ws = ready(&world, &bob).await;
    let t = create(&alice, &bob, 100).await;
    let sealed = seal(&t, &alice, &bob, &plain(100));
    let pinned: TransferView = serde_json::from_slice(
        &alice
            .client
            .put_json(
                &format!("/api/v1/transfers/{}/envelope", t.transfer_id),
                &sealed.envelope,
            )
            .await
            .expect(200)
            .body,
    )
    .unwrap();
    assert_eq!(pinned.state, TransferState::Negotiating);
    bob.client
        .post(
            &format!("/api/v1/transfers/{}/lease", t.transfer_id),
            json!({"kind": "direct", "expectedVersion": pinned.version}),
        )
        .await
        .expect(200);
    let receipt = receipt_for(&bob, &bob.keys, &t, &sealed.envelope.envelope_hash);
    let r = bob
        .client
        .send(
            "POST",
            &format!("/api/v1/transfers/{}/receipt", t.transfer_id),
            &[],
            serde_json::to_vec(&receipt).unwrap(),
        )
        .await;
    r.expect(409);
    assert_eq!(r.code(), "no_delivery_permit");
}

/// F-22: key rotation. New transfers go to the new version, pending ones still close with the
/// old key, and the old version stays published.
#[laravel::test(app = node)]
async fn device_key_rotation_keeps_pending_transfers(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let pending = create(&bob, &alice, 100).await;
    let sealed = seal(&pending, &bob, &alice, &plain(100));
    let queued = upload(&bob, &pending, &sealed).await;

    let new_keys = guide_crypto::DeviceKeys::generate();
    let challenge: ChallengeView = serde_json::from_slice(
        &alice
            .client
            .post("/api/v1/devices/challenge", json!({}))
            .await
            .expect(201)
            .body,
    )
    .unwrap();
    let bytes = guide_crypto::enroll_challenge_bytes(&challenge.challenge, &alice.identity.fingerprint).unwrap();
    let body = |new: String, current: String, id: uuid::Uuid| {
        json!({"signPublicKey": new_keys.sign_public_b64(), "wrapPublicKey": new_keys.wrap_public_b64(), "challengeId": id,
               "challengeSignature": new, "currentKeySignature": current})
    };
    // Proof by the old key only, or by the new key only, is not enough.
    alice
        .client
        .post(
            "/api/v1/devices/me/keys",
            body(alice.keys.sign(&bytes), alice.keys.sign(&bytes), challenge.challenge_id),
        )
        .await
        .expect(403);
    alice
        .client
        .post(
            "/api/v1/devices/me/keys",
            body(new_keys.sign(&bytes), new_keys.sign(&bytes), challenge.challenge_id),
        )
        .await
        .expect(403);
    let rotated = alice
        .client
        .post(
            "/api/v1/devices/me/keys",
            body(new_keys.sign(&bytes), alice.keys.sign(&bytes), challenge.challenge_id),
        )
        .await;
    rotated.expect(201);
    assert_eq!(
        (
            rotated.json()["keyVersion"].as_u64(),
            rotated.json()["previousKeyVersion"].as_u64()
        ),
        (Some(2), Some(1))
    );
    // The challenge was single use.
    alice
        .client
        .post(
            "/api/v1/devices/me/keys",
            body(new_keys.sign(&bytes), alice.keys.sign(&bytes), challenge.challenge_id),
        )
        .await
        .expect(403);

    let directory = bob.client.get("/api/v1/directory").await.json();
    let entry = directory
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["deviceId"] == alice.device_id.as_str())
        .unwrap()
        .clone();
    assert_eq!(entry["keyVersion"], 2);
    bob.client
        .get(&format!("/api/v1/devices/{}/keys/1", alice.device_id))
        .await
        .expect(200);
    let stale = bob
        .client
        .post(
            "/api/v1/transfers",
            json!({"recipientDeviceId": alice.device_id, "sizeBytes": 10, "recipientKeyVersion": 1}),
        )
        .await;
    stale.expect(409);
    assert_eq!(stale.code(), "recipient_key_changed");
    bob.client
        .post(
            "/api/v1/transfers",
            json!({"recipientDeviceId": alice.device_id, "sizeBytes": 10, "recipientKeyVersion": 2}),
        )
        .await
        .expect(201);

    // The transfer pinned to version 1 still closes with a receipt signed by the old key.
    let id = pending.transfer_id;
    alice
        .client
        .post(
            &format!("/api/v1/transfers/{id}/lease"),
            json!({"kind": "download", "expectedVersion": queued.version}),
        )
        .await
        .expect(200);
    let receipt = receipt_for(&alice, &alice.keys, &pending, &sealed.envelope.envelope_hash);
    let done = alice
        .client
        .send(
            "POST",
            &format!("/api/v1/transfers/{id}/receipt"),
            &[],
            serde_json::to_vec(&receipt).unwrap(),
        )
        .await;
    done.expect(200);
    assert_eq!(done.json()["state"], "DELIVERED");
    let audit = laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE type = 'device.key.rotate'")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(audit, Some(1));
}

/// F-02/F-06: after disposal the wrapped key is in neither the database file nor its WAL, and
/// the disposal record keeps logical and physical evidence apart.
#[laravel::test(app = node)]
async fn disposal_leaves_no_wrapped_key_on_disk(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let secure = laravel::db::query!("PRAGMA secure_delete")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(secure, Some(1));
    let t = create(&alice, &bob, 100).await;
    let sealed = seal(&t, &alice, &bob, &plain(100));
    let queued = upload(&alice, &t, &sealed).await;
    let id = t.transfer_id;
    bob.client
        .post(
            &format!("/api/v1/transfers/{id}/lease"),
            json!({"kind": "download", "expectedVersion": queued.version}),
        )
        .await
        .expect(200);
    let receipt = receipt_for(&bob, &bob.keys, &t, &sealed.envelope.envelope_hash);
    bob.client
        .send(
            "POST",
            &format!("/api/v1/transfers/{id}/receipt"),
            &[],
            serde_json::to_vec(&receipt).unwrap(),
        )
        .await
        .expect(200);
    let dir = app::services::support::data_dir();
    let needle = sealed.envelope.body.wrapped_key.as_bytes();
    let on_disk = || {
        ["guide.sqlite", "guide.sqlite-wal"]
            .iter()
            .filter(|file| {
                std::fs::read(dir.join(file))
                    .unwrap_or_default()
                    .windows(needle.len())
                    .any(|w| w == needle)
            })
            .count()
    };
    assert!(
        on_disk() > 0,
        "the wrapped key is on disk before disposal (the probe looks at the right files)"
    );
    let report = app::transfers::cleanup::run_once().await.unwrap();
    assert_eq!(report.disposed, 1);
    let id_text = id.to_string();
    let row = laravel::db::query!(
        "SELECT verified, physical_verified, physical_method FROM disposal_records WHERE transfer_id = {id_text}"
    )
    .select_one()
    .await
    .unwrap()
    .unwrap();
    assert_eq!(row.try_get::<i64>("verified").unwrap(), 1);
    assert_eq!(row.try_get::<i64>("physical_verified").unwrap(), 1);
    assert!(row.try_get::<String>("physical_method").unwrap().contains("not proven"));
    let idem = laravel::db::query!("SELECT COUNT(*) FROM outbox WHERE transfer_id = {id_text} AND kind = 'notify'")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(idem, Some(0), "delivered notifications for the transfer are gone");

    assert_eq!(on_disk(), 0, "wrapped key still in the database file or WAL");
}

/// F-03: shutdown stops accepting and returns within the drain period even with an idle
/// keep-alive connection open; a later connection attempt is refused.
#[laravel::test(app = node)]
async fn shutdown_drains_within_the_grace_period(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let addr = world.node.addr;
    let idle = alice.client.connect().await.unwrap();
    alice.client.get("/api/v1/me").await.expect(200);
    let started = std::time::Instant::now();
    world.node.stop().await;
    let took = started.elapsed();
    assert!(
        took < app::edge::DRAIN + std::time::Duration::from_secs(2),
        "drain took {took:?}"
    );
    assert!(
        tokio::net::TcpStream::connect(addr).await.is_err(),
        "no longer accepting"
    );
    drop(idle);
}

/// F-07: every checkpoint is verified; an unreadable key file is an error, never a new key.
#[laravel::test(app = node)]
async fn audit_checkpoints_all_verified_and_keys_not_regenerated(app: Application) {
    let world = World::new(&app).await;
    world.member("alice").await;
    app::services::audit::checkpoint().await.unwrap();
    world.member("bob").await;
    app::services::audit::checkpoint().await.unwrap();
    assert!(app::services::audit::verify(None).await.unwrap().ok());
    assert!(
        laravel::db::query!("UPDATE checkpoints SET head_hash = 'x' WHERE id = 1")
            .update()
            .await
            .is_err(),
        "checkpoints are append-only"
    );
    laravel::db::query!("DROP TRIGGER checkpoints_no_update")
        .statement()
        .await
        .unwrap();
    laravel::db::query!("UPDATE checkpoints SET head_hash = 'AAAA' WHERE id = 1")
        .update()
        .await
        .unwrap();
    let report = app::services::audit::verify(None).await.unwrap();
    assert!(
        report.problems.iter().any(|p| p.starts_with("checkpoint")),
        "{:?}",
        report.problems
    );

    let dir = app::testing::fresh_dir();
    std::fs::create_dir_all(dir.join("audit.key")).unwrap();
    assert!(app::services::support::secret_key_at(dir.join("audit.key")).is_err());
    assert!(dir.join("audit.key").is_dir(), "nothing was written over it");
}

/// F-08: refusals and administrator content probes reach the audit chain with minimal fields.
#[laravel::test(app = node)]
async fn refusals_and_admin_probes_are_audited(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let t = create(&alice, &bob, 10).await;
    alice
        .client
        .get(&format!("/api/v1/transfers/{}", uuid::Uuid::new_v4()))
        .await
        .expect(404);
    world
        .admin
        .get(&format!("/api/v1/transfers/{}/envelope", t.transfer_id))
        .await
        .expect(404);
    let probes = laravel::db::query!("SELECT event FROM audit_events WHERE type = 'admin.content.denied'")
        .select_as::<String>()
        .await
        .unwrap();
    assert_eq!(probes.len(), 1);
    assert!(probes[0].contains("envelope"));
    let refused = laravel::db::query!("SELECT event FROM audit_events WHERE type = 'access.denied'")
        .select_as::<String>()
        .await
        .unwrap();
    assert!(refused.iter().any(|e| e.contains("404:not_found")), "{refused:?}");
    assert!(refused.iter().all(|e| !e.contains("127.0.0.1")), "no raw address");
}

/// F-09 and the T07 hooks: CA location rules, no device keys made on the CA host by default,
/// and `serve` refusing the injected clock in a build without the `test-clock` feature.
#[laravel::test(app = node)]
async fn pki_commands_and_test_clock_guard(app: Application) {
    crate::support::migrate(&app).await;
    let data = app::services::support::data_dir();
    let outside = app::testing::fresh_dir();
    let ca = outside.join("ca");
    app.command(&format!("pki:init --ca-dir {}", data.join("ca").display()))
        .await
        .assert_failed();
    app.command(&format!("pki:init --ca-dir {}", ca.display()))
        .await
        .assert_successful();
    let out = outside.join("dev.crt");
    app.command(&format!(
        "pki:issue-device --label dev --out {} --ca-dir {}",
        out.display(),
        ca.display()
    ))
    .await
    .assert_failed();
    assert!(!out.exists() && !out.with_extension("key").exists());
    app.command(&format!(
        "pki:issue-device --label admin-browser --out {} --ca-dir {} --allow-ca-host-key",
        out.display(),
        ca.display()
    ))
    .await
    .assert_successful();
    assert!(out.exists() && out.with_extension("key").exists());

    use app::services::support::test_clock_permitted;
    assert!(
        !test_clock_permitted(false, false),
        "a build without the feature never honours GUIDE_TEST_CLOCK"
    );
    assert!(!test_clock_permitted(true, true), "never in production");
    assert!(test_clock_permitted(true, false));
    assert_eq!(
        app::services::support::now_ms() / 60_000,
        laravel::now().timestamp().as_millisecond() / 60_000
    );
}

/// ADR 0007: `/assets/*` comes from the binary, independent of the working directory.
#[laravel::test(app = node)]
async fn assets_are_served_from_the_binary(app: Application) {
    let world = World::new(&app).await;
    let anonymous = world.node.client(None);
    let css = anonymous.get("/assets/guide.css").await;
    css.expect(200);
    assert_eq!(css.body.as_ref(), include_bytes!("../../public/assets/guide.css"));
    anonymous.get("/assets/fonts/lato-400.ttf").await.expect(200);
    anonymous.get("/favicon.ico").await.expect(200);
    anonymous.get("/assets/../.env").await.expect(404);
    anonymous.get("/assets/missing.css").await.expect(404);
    assert!(app::http::handlers::assets::find("assets/logo.svg").is_some());
    anonymous.get("/assets/textures/giris.webp").await.expect(200);
    let headers = |path: &str| {
        let response = app::http::handlers::assets::serve(path);
        let get = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        (get("content-type"), get("cache-control"), get("x-content-type-options"))
    };
    let year = "public, max-age=31536000, immutable";
    assert_eq!(
        headers("assets/textures/giris.webp"),
        ("image/webp".into(), year.into(), "nosniff".into())
    );
    assert_eq!(
        headers("assets/logo.svg"),
        ("image/svg+xml".into(), "public, max-age=3600".into(), "nosniff".into())
    );
    // Design sources the panel does not use stay out of the binary (`docs/design/kaynak`).
    for unused in [
        "assets/icons/accept.svg",
        "assets/textures/kapak.png",
        "assets/textures/yan-panel.webp",
    ] {
        assert!(app::http::handlers::assets::find(unused).is_none(), "{unused}");
    }
    assert_eq!(
        headers("assets/fonts/lato-400.ttf"),
        ("font/ttf".into(), year.into(), "nosniff".into())
    );
    assert_eq!(
        headers("assets/guide.css").1,
        "public, max-age=3600",
        "stylesheet keeps a short lifetime"
    );
}

/// `admin:set-cert` (console only): the old browser certificate stops working, the new one
/// signs in, the change is audited; a non-admin and a malformed fingerprint are refused.
#[laravel::test(app = node)]
async fn admin_set_cert_console_replaces_browser_certificate(app: Application) {
    let world = World::new(&app).await;
    let _alice = world.member("alice").await;
    let fresh = world.pki.identity("admin-browser-2");
    // A base64url fingerprint may start with '-' (1 in 64): it must still parse as the value.
    app.command("admin:set-cert --username admin --cert-fingerprint -AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .await
        .assert_successful();
    app.command(&format!(
        "admin:set-cert --username admin --cert-fingerprint {}",
        fresh.fingerprint
    ))
    .await
    .assert_successful();
    world.admin.get("/api/v1/me").await.expect(401);
    let renewed = world.node.client(Some(&fresh)).login("admin").await;
    renewed.get("/api/v1/admin/users").await.expect(200);
    let audited = laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE type = 'admin.user.set_cert'")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(audited, Some(2), "both console changes are audited");
    app.command(&format!(
        "admin:set-cert --username alice --cert-fingerprint {}",
        fresh.fingerprint
    ))
    .await
    .assert_failed();
    app.command("admin:set-cert --username admin --cert-fingerprint short")
        .await
        .assert_failed();
    // The PEM path form: back to the original browser certificate.
    let pem = std::env::temp_dir().join(format!("guide-admin-cert-{}.pem", std::process::id()));
    std::fs::write(&pem, &world.admin_identity.cert).unwrap();
    app.command(&format!("admin:set-cert --username admin --cert {}", pem.display()))
        .await
        .assert_successful();
    let _ = std::fs::remove_file(&pem);
    let stale = world
        .node
        .client(Some(&fresh))
        .post("/api/v1/auth/login", json!({"username": "admin", "password": PASSWORD}))
        .await;
    assert_ne!(
        stale.status, 200,
        "the replaced browser certificate no longer signs in as admin"
    );
    world
        .node
        .client(Some(&world.admin_identity))
        .login("admin")
        .await
        .get("/api/v1/admin/users")
        .await
        .expect(200);
}

/// `admin:convert-ldap`: the last active local administrator is kept; a local user converts.
#[laravel::test(app = node)]
async fn admin_convert_ldap_console_keeps_last_local_admin(app: Application) {
    let world = World::new(&app).await;
    let _alice = world.member("alice").await;
    app.command("admin:convert-ldap --username admin").await.assert_failed();
    app.command("admin:convert-ldap --username alice")
        .await
        .assert_successful();
    let source = laravel::db::query!("SELECT auth_source FROM users WHERE username = 'alice'")
        .scalar::<String>()
        .await
        .unwrap();
    assert_eq!(source.as_deref(), Some("ldap"));
    app.command("admin:convert-ldap --username nobody")
        .await
        .assert_failed();
}

/// Guide 9 single writer: a second `serve`/`migrate` on a locked data directory is refused at
/// startup by a real second process; the lock file names the holder (node id and PID), and the
/// lock dies with its holder.
#[test]
fn second_writer_is_refused_by_the_data_dir_lock() {
    use app::services::node_lock;
    let dir = app::testing::fresh_dir();
    let held = node_lock::acquire(&dir, "edge-a").expect("first writer");
    let holder = node_lock::holder(&dir).unwrap();
    assert!(holder.contains("nodeId=edge-a") && holder.contains(&format!("pid={}", std::process::id())));
    let again = node_lock::acquire(&dir, "edge-b").unwrap_err();
    assert!(again.contains("kilitli") && again.contains("edge-a"), "{again}");
    assert!(
        node_lock::holder(&dir).unwrap().contains("edge-a"),
        "refused writer must not clobber the holder"
    );

    let url = format!("sqlite://{}/guide.sqlite?mode=rwc&journal_mode=wal", dir.display());
    for args in [
        &["migrate", "--force"][..],
        &["serve", "--listen", "127.0.0.1:0"][..],
        &["backup:restore", "--in", "/nonexistent", "--key-file", "/nonexistent"][..],
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_guide-edge"))
            .args(args)
            .env("DATABASE_URL", &url)
            .env("GUIDE_DATA_DIR", &dir)
            .env("GUIDE_NODE_ID", "edge-b")
            .env("APP_ENV", "local")
            .output()
            .expect("second process");
        let stderr = String::from_utf8_lossy(&out.stderr).to_string() + &String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{args:?} must be refused: {stderr}");
        assert!(
            stderr.contains("kilitli") && stderr.contains("edge-a"),
            "{args:?}: {stderr}"
        );
    }
    drop(held);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_guide-edge"))
        .args(["migrate", "--force"])
        .env("DATABASE_URL", &url)
        .env("GUIDE_DATA_DIR", &dir)
        .env("GUIDE_NODE_ID", "edge-b")
        .env("APP_ENV", "local")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "after release: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(node_lock::holder(&dir).unwrap().contains("nodeId=edge-b"));
    assert!(
        node_lock::acquire(&dir, "edge-c").is_ok(),
        "lock released with the process"
    );
}

/// Guide 9 backup and restore: `backup:create` is encrypted (AES-256-GCM, passphrase file),
/// carries no queue or message content, and `backup:restore` on a new node ends every session,
/// turns the open transfer and unread message into explicit `RESTORED_WITHOUT_DATA` failures,
/// and does not bring deleted content back. A wrong key or a tampered file is refused.
#[laravel::test(app = node)]
async fn backup_excludes_content_and_restore_fails_open_work_explicitly(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let t = create(&alice, &bob, 40_000).await;
    let sealed = seal(&t, &alice, &bob, &plain(40_000));
    assert_eq!(upload(&alice, &t, &sealed).await.state, TransferState::Queued);
    let (_, direct) = crate::messaging::conversation(&alice, "DIRECT", &[&bob], None).await;
    let set = crate::messaging::devices(&alice, direct.conversation_id).await;
    let message = crate::messaging::seal(&alice, direct.conversation_id, set.version, &set, "gizli-icerik-XYZ");
    crate::messaging::post(&alice, &message).await.expect(201);

    let outside = app::testing::fresh_dir();
    std::fs::create_dir_all(&outside).unwrap();
    let key_file = outside.join("backup.pass");
    std::fs::write(&key_file, "dogru-parola-uzun-1\n").unwrap();
    let out = outside.join("node.gbk");
    app.command(&format!(
        "backup:create --out {} --key-file {}",
        out.display(),
        key_file.display()
    ))
    .await
    .assert_successful();
    let sealed_backup = std::fs::read(&out).unwrap();
    assert!(sealed_backup.starts_with(b"GUIDEBK1"));
    assert!(
        !sealed_backup.windows(7).any(|w| w == b"SQLite " || w == b"alice\0\0"),
        "backup is not plaintext SQLite"
    );
    let plain_db = app::services::backup::open(b"dogru-parola-uzun-1", &sealed_backup).unwrap();
    assert!(plain_db.starts_with(b"SQLite format 3"));
    let envelope_text = laravel::db::query!("SELECT body FROM envelopes")
        .scalar::<Option<String>>()
        .await
        .unwrap()
        .flatten()
        .unwrap();
    let probe = &envelope_text.as_bytes()[envelope_text.len() / 2..envelope_text.len() / 2 + 32];
    assert!(
        !plain_db.windows(probe.len()).any(|w| w == probe),
        "envelope body excluded from the backup"
    );
    let message_body = laravel::db::query!("SELECT body FROM messages")
        .scalar::<Option<String>>()
        .await
        .unwrap()
        .flatten()
        .unwrap();
    let probe = &message_body.as_bytes()[message_body.len() / 2..message_body.len() / 2 + 32];
    assert!(
        !plain_db.windows(probe.len()).any(|w| w == probe),
        "message body excluded from the backup"
    );
    assert!(
        !std::fs::read_dir(app::services::support::data_dir().join("tmp"))
            .unwrap()
            .any(|_| true),
        "plain copy removed"
    );
    let mut tampered = sealed_backup.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(app::services::backup::open(b"dogru-parola-uzun-1", &tampered).is_err());
    assert!(app::services::backup::open(b"yanlis-parola-uzun-1", &sealed_backup).is_err());

    // Restore on a fresh node (new disk): no pool is open on the target file yet.
    let target_dir = app::testing::fresh_dir();
    let restored = app::testing::node_in(&target_dir);
    let wrong = outside.join("wrong.pass");
    std::fs::write(&wrong, "yanlis-parola-uzun-1").unwrap();
    restored
        .command(&format!(
            "backup:restore --in {} --key-file {}",
            out.display(),
            wrong.display()
        ))
        .await
        .assert_failed();
    restored
        .command(&format!(
            "backup:restore --in {} --key-file {}",
            out.display(),
            key_file.display()
        ))
        .await
        .assert_successful();
    let id = t.transfer_id.to_string();
    let message_id = message.body.header.message_id.to_string();
    restored
        .scope(async || {
            let open_sessions = laravel::db::query!("SELECT COUNT(*) FROM auth_sessions WHERE revoked_at IS NULL")
                .scalar::<i64>()
                .await
                .unwrap();
            assert_eq!(open_sessions, Some(0), "every session ends on restore");
            let state = laravel::db::query!("SELECT state || '/' || reason FROM transfers WHERE id = {id}")
                .scalar::<String>()
                .await
                .unwrap();
            assert_eq!(state.as_deref(), Some("FAILED/RESTORED_WITHOUT_DATA"));
            let body = laravel::db::query!("SELECT body FROM messages WHERE id = {message_id}")
                .scalar::<Option<String>>()
                .await
                .unwrap();
            assert_eq!(body, Some(None), "deleted content is not brought back");
            let reason = laravel::db::query!("SELECT purge_reason FROM messages WHERE id = {message_id}")
                .scalar::<String>()
                .await
                .unwrap();
            assert_eq!(reason.as_deref(), Some("RESTORED_WITHOUT_DATA"));
            let users = laravel::db::query!("SELECT COUNT(*) FROM users WHERE username IN ('alice','bob')")
                .scalar::<i64>()
                .await
                .unwrap();
            assert_eq!(users, Some(2), "identity and policy data come back");
            let events = laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE type = 'backup.restored'")
                .scalar::<i64>()
                .await
                .unwrap();
            assert_eq!(events, Some(1));
            let report = app::services::audit::verify(None).await.unwrap();
            assert!(report.ok(), "{:?}", report.problems);
        })
        .await;
}

/// A device revoked or a service key withdrawn after the backup must not come back to life with
/// the restore: every active device waits for the administrator again. The administrator signs in
/// with the browser certificate, and an approved device returns without a new enrollment code.
#[laravel::test(app = node)]
async fn restore_puts_every_device_back_to_administrator_approval(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let key = world
        .admin
        .post(
            "/api/v1/admin/service-keys",
            json!({"name": "izleme", "certFingerprint": bob.identity.fingerprint, "ttlDays": 30}),
        )
        .await;
    key.expect(201);
    let code = world
        .admin
        .post("/api/v1/admin/enrollments", json!({"userId": alice.user_id}))
        .await;
    code.expect(201);
    let outside = app::testing::fresh_dir();
    std::fs::create_dir_all(&outside).unwrap();
    let key_file = outside.join("backup.pass");
    std::fs::write(&key_file, "dogru-parola-uzun-1").unwrap();
    let out = outside.join("node.gbk");
    let files = format!("{} --key-file {}", out.display(), key_file.display());
    app.command(&format!("backup:create --out {files}"))
        .await
        .assert_successful();
    // After the backup: bob's laptop is stolen and revoked.
    world
        .admin
        .patch(
            &format!("/api/v1/admin/devices/{}", bob.device_id),
            json!({"action": "revoke"}),
        )
        .await
        .expect(200);

    let restored = app::testing::node_in(&app::testing::fresh_dir());
    restored
        .command(&format!("backup:restore --in {files}"))
        .await
        .assert_successful();
    restored
        .scope(async || {
            let node = crate::support::Node::start(&restored, &world.pki).await;
            let login = json!({"username": "bob", "password": PASSWORD});
            let stolen = node.client(Some(&bob.identity)).post("/api/v1/auth/login", login).await;
            stolen.expect(403);
            assert_eq!(stolen.code(), "device_pending");
            for (sql, what) in [
                ("SELECT COUNT(*) FROM devices WHERE status = 'ACTIVE'", "active device"),
                (
                    "SELECT COUNT(*) FROM service_keys WHERE revoked_at IS NULL",
                    "service key",
                ),
                (
                    "SELECT COUNT(*) FROM enrollments WHERE used_at IS NULL AND expires_at > unixepoch('subsec') * 1000",
                    "enrollment code",
                ),
            ] {
                let left = laravel::db::default_connection()
                    .unwrap()
                    .query(laravel::db::AssertSqlSafe(sql))
                    .scalar::<i64>()
                    .await
                    .unwrap();
                assert_eq!(left, Some(0), "{what} came back");
            }

            // The administrator is not locked out, and approval needs no new code.
            let admin = node.client(Some(&world.admin_identity)).login("admin").await;
            let fingerprint =
                guide_crypto::key_fingerprint(&alice.keys.sign_public_b64(), &alice.keys.wrap_public_b64()).unwrap();
            admin
                .patch(
                    &format!("/api/v1/admin/devices/{}", alice.device_id),
                    json!({"action": "approve", "keyFingerprint": fingerprint}),
                )
                .await
                .expect(200);
            let back = node.client(Some(&alice.identity)).login("alice").await;
            back.get("/api/v1/me").await.expect(200);
            node.stop().await;
        })
        .await;
}

/// `ops/backup.sh` pipes the audit archives through `backup:seal-archive`: the file is encrypted,
/// opens only with the backup key, and is never accepted as a database backup.
#[laravel::test(app = node)]
async fn audit_archives_are_sealed_with_the_backup_key(app: Application) {
    use std::io::Write;
    migrate(&app).await;
    let dir = app::testing::fresh_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(name).display().to_string();
    std::fs::write(path("key"), [7u8; 32]).unwrap();
    std::fs::write(path("other"), [8u8; 32]).unwrap();
    let edge = |args: &[&str]| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_guide-edge"));
        command
            .args(args)
            .env("DATABASE_URL", format!("sqlite://{}?mode=rwc", path("own.sqlite")))
            .env("GUIDE_DATA_DIR", &dir)
            .env("APP_ENV", "local")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        command
    };
    let plain = b"period-1-20.jsonl transfer.disposed".repeat(9000);
    let sealed_path = path("audit.tar.gz.gbk");
    let mut child = edge(&["backup:seal-archive", "--out", &sealed_path, "--key-file", &path("key")])
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&plain).unwrap();
    assert!(child.wait().unwrap().success());
    let sealed = std::fs::read(&sealed_path).unwrap();
    assert!(!sealed.windows(9).any(|w| w == b"transfer."), "encrypted");

    let open = |key: &str, out: &str| {
        edge(&[
            "backup:open-archive",
            "--in",
            &sealed_path,
            "--out",
            &path(out),
            "--key-file",
            &path(key),
        ])
        .status()
        .unwrap()
        .success()
    };
    assert!(open("key", "plain"));
    assert_eq!(std::fs::read(path("plain")).unwrap(), plain);
    assert!(!open("other", "wrong"));
    assert!(!dir.join("wrong").exists());

    // Neither an archive nor any other sealed file replaces the database.
    let sealed_text = app::services::backup::seal(&[7u8; 32], b"not a database").unwrap();
    std::fs::write(path("text.gbk"), sealed_text).unwrap();
    for input in [&sealed_path, &path("text.gbk")] {
        app.command(&format!("backup:restore --in {input} --key-file {}", path("key")))
            .await
            .assert_failed();
    }
    let users = laravel::db::query!("SELECT COUNT(*) FROM users").scalar::<i64>().await;
    assert_eq!(users.unwrap(), Some(0), "the database is untouched");
}

/// T13 (code level, partial): the edge and the client resolve names only for hosts the operator
/// configured. Every call that can trigger a DNS lookup or open an outbound connection is listed
/// here with the configured value it uses; a new one fails this test until it is reviewed.
/// WebRTC uses no ICE servers (no STUN/TURN) and mDNS stays off by default. This does not
/// observe packets (no pcap); it pins the code paths.
#[test]
fn no_dns_resolution_outside_configured_hosts() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![];
    let mut stack = vec![
        root.join("src"),
        root.join("crates/guide-client/src"),
        root.join("crates/guide-pki/src"),
        root.join("crates/guide-contracts/src"),
        root.join("crates/guide-mobile-core/src"),
    ];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") && !path.ends_with("tests.rs") {
                files.push(path);
            }
        }
    }
    // (file suffix, pattern, configured source of the host)
    let allowed = [
        (
            "guide-client/src/ws.rs",
            "TcpStream::connect((host.as_str(), port))",
            "profile edge_url",
        ),
        (
            "guide-client/src/api.rs",
            "reqwest::Client::builder()",
            "profile edge_url (https_only, no_proxy)",
        ),
        (
            "guide-mobile-core/src/probe.rs",
            "reqwest::Client::builder()",
            "address typed in the setup wizard (https_only, no_proxy, no redirects)",
        ),
        (
            "src/services/ldap.rs",
            "LdapConnAsync::with_settings(settings, config.settings.url.trim())",
            "GUIDE_LDAP_URL",
        ),
        (
            "src/console/serve.rs",
            "TcpListener::bind(&address)",
            "GUIDE_LISTEN / --listen",
        ),
    ];
    let risky = [
        "to_socket_addrs",
        "lookup_host",
        "TcpStream::connect",
        "UdpSocket::bind",
        "reqwest::Client::builder",
        "reqwest::get",
        "LdapConnAsync",
        "TcpListener::bind",
        "getaddrinfo",
        "hyper::client",
        "hyper_util::client",
    ];
    let mut found = vec![];
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        let name = file.strip_prefix(root).unwrap().display().to_string();
        for (n, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.trim_start().starts_with("use ") {
                continue;
            }
            if risky.iter().any(|r| code.contains(r)) {
                let ok = allowed
                    .iter()
                    .any(|(f, pattern, _)| name.ends_with(f) && code.contains(pattern));
                found.push((name.clone(), n + 1, line.trim().to_string(), ok));
            }
        }
    }
    let unreviewed: Vec<_> = found.iter().filter(|f| !f.3).collect();
    assert!(
        unreviewed.is_empty(),
        "name resolution / outbound connection outside configured hosts: {unreviewed:?}"
    );
    for (f, pattern, _) in allowed {
        assert!(
            found.iter().any(|x| x.0.ends_with(f) && x.2.contains(pattern)),
            "allow-list entry no longer present: {f}"
        );
    }
    let p2p = std::fs::read_to_string(root.join("crates/guide-client/src/p2p.rs")).unwrap();
    assert!(p2p.contains("ice_servers: vec![]"), "no STUN/TURN servers");
    assert!(!p2p.contains("stun:") && !p2p.contains("turn:"));
    assert!(p2p.contains("allow_mdns: false"), "mDNS off by default");
    // The edge has no outbound HTTP client dependency.
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let deps = &manifest[manifest.find("[dependencies]").unwrap()..manifest.find("[dev-dependencies]").unwrap()];
    assert!(!deps.contains("reqwest"), "edge must not carry an HTTP client");
}

/// F-33: the pre-migrate backup runs against a database that has not reached the newest
/// migration yet (here: no `message_reads`); the scrub step must not fail on the missing table.
#[laravel::test(app = node)]
async fn backup_works_before_the_read_receipts_migration(app: Application) {
    let _world = World::new(&app).await;
    laravel::db::query!("DROP TABLE message_reads")
        .statement()
        .await
        .unwrap();
    let outside = app::testing::fresh_dir();
    std::fs::create_dir_all(&outside).unwrap();
    let key_file = outside.join("backup.pass");
    std::fs::write(&key_file, "dogru-parola-uzun-1\n").unwrap();
    let out = outside.join("eski.gbk");
    app.command(&format!(
        "backup:create --out {} --key-file {}",
        out.display(),
        key_file.display()
    ))
    .await
    .assert_successful();
    assert!(std::fs::read(&out).unwrap().starts_with(b"GUIDEBK1"));
}
