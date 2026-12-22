use guide_contracts::TokenPair;
use laravel::testing::prelude::*;
use serde_json::json;

use crate::support::{PASSWORD, World, migrate};

fn node() -> Application {
    app::testing::node()
}

#[laravel::test(app = node)]
async fn migrations_run_twice_without_loss(app: Application) {
    migrate(&app).await;
    app::services::identity::create_first_admin("admin", "Yönetici", PASSWORD.into(), None)
        .await
        .unwrap();
    migrate(&app).await;
    let users = laravel::db::query!("SELECT COUNT(*) FROM users")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(users, Some(1));
    let fk = laravel::db::query!("PRAGMA foreign_keys")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(fk, Some(1), "foreign keys must be enforced");
}

#[laravel::test(app = node)]
async fn first_admin_only_once(app: Application) {
    migrate(&app).await;
    app::services::identity::create_first_admin("admin", "Yönetici", PASSWORD.into(), None)
        .await
        .unwrap();
    let second = app::services::identity::create_first_admin("other", "Other", PASSWORD.into(), None).await;
    assert_eq!(second.unwrap_err().code, "admin_exists");
    app.command("admin:create --username third").await.assert_failed();
}

#[laravel::test(app = node)]
async fn enrollment_approval_login_refresh_rotation(app: Application) {
    let world = World::new(&app).await;
    let user_id = world.user("alice").await;
    let (device_id, _keys, identity, fingerprint) = world.enroll_with_fingerprint(&user_id, "alice").await;
    let device = world.node.client(Some(&identity));

    // Pending device cannot log in until an administrator approves it.
    let pending = device
        .post("/api/v1/auth/login", json!({"username": "alice", "password": PASSWORD}))
        .await;
    pending.expect(403);
    assert_eq!(pending.code(), "device_pending");

    // F-01: approval without the fingerprint, or with a different one, is refused.
    let missing = world
        .admin
        .patch(
            &format!("/api/v1/admin/devices/{device_id}"),
            json!({"action": "approve"}),
        )
        .await;
    missing.expect(400);
    assert_eq!(missing.code(), "fingerprint_required");
    let wrong = world
        .admin
        .patch(
            &format!("/api/v1/admin/devices/{device_id}"),
            json!({"action": "approve", "keyFingerprint": "AAAA"}),
        )
        .await;
    wrong.expect(409);
    assert_eq!(wrong.code(), "fingerprint_mismatch");
    device
        .post("/api/v1/auth/login", json!({"username": "alice", "password": PASSWORD}))
        .await
        .expect(403);
    world.approve_with(&device_id, &fingerprint).await;
    let login = device
        .post("/api/v1/auth/login", json!({"username": "alice", "password": PASSWORD}))
        .await;
    login.expect(200);
    let tokens: TokenPair = serde_json::from_slice(&login.body).unwrap();

    let me = device.with_token(&tokens.access_token).get("/api/v1/me").await;
    me.expect(200);
    assert_eq!(me.json()["deviceId"], device_id);
    assert_eq!(me.json()["deviceStatus"], "ACTIVE");

    // Rotation: the new refresh token works once; reusing the old one ends the session.
    let rotated = device
        .post("/api/v1/auth/refresh", json!({"refreshToken": tokens.refresh_token}))
        .await;
    rotated.expect(200);
    let rotated: TokenPair = serde_json::from_slice(&rotated.body).unwrap();
    app.travel(11.seconds());
    let reuse = device
        .post("/api/v1/auth/refresh", json!({"refreshToken": tokens.refresh_token}))
        .await;
    reuse.expect(401);
    assert_eq!(reuse.code(), "refresh_reused");
    device
        .with_token(&rotated.access_token)
        .get("/api/v1/me")
        .await
        .expect(401);
    device
        .post("/api/v1/auth/refresh", json!({"refreshToken": rotated.refresh_token}))
        .await
        .expect(401);

    // The enrollment code was single use.
    let audit = laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE type = 'device.enroll'")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(audit, Some(1));
    let report = app::services::audit::verify(None).await.unwrap();
    assert!(report.ok(), "{:?}", report.problems);
}

#[laravel::test(app = node)]
async fn enrollment_code_is_single_use_and_proof_is_bound_to_certificate(app: Application) {
    let world = World::new(&app).await;
    let user_id = world.user("bob").await;
    let code = world
        .admin
        .post("/api/v1/admin/enrollments", json!({"userId": user_id}))
        .await
        .json()["code"]
        .as_str()
        .unwrap()
        .to_string();
    let identity = world.pki.identity("bob-laptop");
    let other = world.pki.identity("bob-other");
    let device = world.node.client(Some(&identity));
    let keys = guide_crypto::DeviceKeys::generate();
    let challenge = device.post("/api/v1/devices/challenge", json!({})).await.json();
    // Signed for another certificate: rejected.
    let bad = keys.sign(
        &guide_crypto::enroll_challenge_bytes(challenge["challenge"].as_str().unwrap(), &other.fingerprint).unwrap(),
    );
    let body = |code: &str, sig: &str, id: &str| {
        json!({
            "code": code, "username": "bob", "password": PASSWORD, "deviceName": "laptop",
            "signPublicKey": keys.sign_public_b64(), "wrapPublicKey": keys.wrap_public_b64(),
            "challengeId": id, "challengeSignature": sig,
        })
    };
    let id = challenge["challengeId"].as_str().unwrap();
    device
        .post("/api/v1/devices/enroll", body(&code, &bad, id))
        .await
        .expect(403);
    let good = keys.sign(
        &guide_crypto::enroll_challenge_bytes(challenge["challenge"].as_str().unwrap(), &identity.fingerprint).unwrap(),
    );
    device
        .post("/api/v1/devices/enroll", body(&code, &good, id))
        .await
        .expect(202);
    // Same challenge again: consumed.
    device
        .post("/api/v1/devices/enroll", body(&code, &good, id))
        .await
        .expect(403);
    // Fresh challenge, reused code: rejected.
    let again = device.post("/api/v1/devices/challenge", json!({})).await.json();
    let sig = keys.sign(
        &guide_crypto::enroll_challenge_bytes(again["challenge"].as_str().unwrap(), &identity.fingerprint).unwrap(),
    );
    let reused = device
        .post(
            "/api/v1/devices/enroll",
            body(&code, &sig, again["challengeId"].as_str().unwrap()),
        )
        .await;
    reused.expect(403);
    assert_eq!(reused.code(), "invalid_code");
    // Unknown fields are rejected.
    let mut extra = body(&code, &sig, again["challengeId"].as_str().unwrap());
    extra["deviceId"] = json!("85191ad6-8ca7-4616-ba27-e0130cd7a959");
    device.post("/api/v1/devices/enroll", extra).await.expect(400);
}

#[laravel::test(app = node)]
async fn authorization_matrix_rejections(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;

    // No client certificate: application access refused.
    let anonymous = world.node.client(None);
    anonymous
        .post("/api/v1/auth/login", json!({"username": "alice", "password": PASSWORD}))
        .await
        .expect(401);
    anonymous.with_token("x").get("/api/v1/me").await.expect(401);
    // Health stays reachable.
    anonymous.get("/api/v1/health/live").await.expect(200);

    // A token presented over another device's certificate is refused (certificate binding).
    let stolen = world
        .node
        .client(Some(&bob.identity))
        .with_token(alice.client.token.as_deref().unwrap());
    stolen.get("/api/v1/me").await.expect(401);

    // USER cannot use admin endpoints; ADMIN-only cannot send or read the directory.
    alice.client.get("/api/v1/admin/users").await.expect(403);
    alice
        .client
        .patch("/api/v1/admin/settings", json!({"expectedVersion": 1, "ttlSecs": 600}))
        .await
        .expect(403);
    world.admin.get("/api/v1/directory").await.expect(403);
    world
        .admin
        .post(
            "/api/v1/transfers",
            json!({"recipientDeviceId": bob.device_id, "sizeBytes": 10, "recipientKeyVersion": 1}),
        )
        .await
        .expect(403);
    // Metrics only with a service key.
    alice.client.get("/api/v1/metrics").await.expect(403);

    // Service key: bound to its certificate, revocable, never a human session.
    let svc_identity = world.pki.identity("metrics-collector");
    let created = world
        .admin
        .post(
            "/api/v1/admin/service-keys",
            json!({"name": "prom", "certFingerprint": svc_identity.fingerprint}),
        )
        .await;
    created.expect(201);
    let secret = created.json()["secret"].as_str().unwrap().to_string();
    let svc = world.node.client(Some(&svc_identity)).with_token(&secret);
    svc.get("/api/v1/metrics").await.expect(200);
    svc.get("/api/v1/directory").await.expect(403);
    svc.get("/api/v1/admin/users").await.expect(403);
    world
        .node
        .client(Some(&alice.identity))
        .with_token(&secret)
        .get("/api/v1/metrics")
        .await
        .expect(401);
    let id = created.json()["id"].as_str().unwrap().to_string();
    world
        .admin
        .send("DELETE", &format!("/api/v1/admin/service-keys/{id}"), &[], vec![])
        .await
        .expect(204);
    svc.get("/api/v1/metrics").await.expect(401);

    // The last active administrator cannot be locked out.
    let admin_id = world.admin.get("/api/v1/me").await.json()["userId"]
        .as_str()
        .unwrap()
        .to_string();
    let locked = world
        .admin
        .patch(&format!("/api/v1/admin/users/{admin_id}"), json!({"status": "LOCKED"}))
        .await;
    locked.expect(409);

    // Locking a user ends their sessions at once; device revocation does too.
    world
        .admin
        .patch(
            &format!("/api/v1/admin/users/{}", alice.user_id),
            json!({"status": "LOCKED"}),
        )
        .await
        .expect(200);
    alice.client.get("/api/v1/me").await.expect(401);
    world
        .admin
        .patch(
            &format!("/api/v1/admin/devices/{}", bob.device_id),
            json!({"action": "revoke"}),
        )
        .await
        .expect(200);
    bob.client.get("/api/v1/me").await.expect(401);
    let relogin = world
        .node
        .client(Some(&bob.identity))
        .post("/api/v1/auth/login", json!({"username": "bob", "password": PASSWORD}))
        .await;
    relogin.expect(403);

    // CIDR policy: a network outside the allow-list is refused before authentication.
    world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": 1, "allowedCidrs": ["10.0.0.0/8"]}),
        )
        .await
        .expect(200);
    world.admin.get("/api/v1/me").await.expect(403);

    // Error bodies follow the contract and leak nothing.
    let body = world.admin.get("/api/v1/me").await.json();
    assert!(body["requestId"].is_string() && body["retryable"] == false && body["code"] == "address_not_allowed");
}

#[laravel::test(app = node)]
async fn tls_12_clients_are_refused(app: Application) {
    let world = World::new(&app).await;
    let identity = world.pki.identity("legacy");
    let config = guide_pki::client_config_versions(
        &world.node.ca_pem,
        Some((&identity.cert, &identity.key)),
        &[&rustls::version::TLS12],
    )
    .unwrap();
    let client = crate::support::Client {
        addr: world.node.addr,
        config,
        token: None,
    };
    assert!(client.connect().await.is_err(), "TLS 1.2 handshake must fail");

    // A certificate from a foreign CA is refused at the handshake too.
    let foreign = crate::support::Pki::new().identity("intruder");
    let tls = world.node.client(Some(&foreign)).connect().await;
    let failed = match tls {
        Err(_) => true,
        Ok(stream) => {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = stream;
            let _ = stream
                .write_all(b"GET /api/v1/health/live HTTP/1.1\r\nhost: x\r\n\r\n")
                .await;
            let mut buf = [0u8; 16];
            !matches!(stream.read(&mut buf).await, Ok(n) if n > 0)
        }
    };
    assert!(failed, "foreign client certificate must be rejected");
}

#[laravel::test(app = node)]
async fn audit_verify_detects_tampering(app: Application) {
    let world = World::new(&app).await;
    world.member("alice").await;
    app.command("audit:checkpoint").await.assert_successful();
    app.command("audit:verify").await.assert_successful();
    laravel::db::query!("DROP TRIGGER audit_events_no_update")
        .statement()
        .await
        .unwrap();
    laravel::db::query!("UPDATE audit_events SET event = replace(event, '\"ok\"', '\"denied\"') WHERE seq = 2")
        .update()
        .await
        .unwrap();
    let report = app::services::audit::verify(None).await.unwrap();
    assert!(
        report.problems.iter().any(|p| p.contains("modified")),
        "{:?}",
        report.problems
    );
    app.command("audit:verify").await.assert_failed();
}

#[laravel::test(app = node)]
async fn audit_verify_detects_truncation(app: Application) {
    let world = World::new(&app).await;
    world.member("alice").await;
    app::services::audit::checkpoint().await.unwrap();
    laravel::db::query!("DROP TRIGGER audit_events_no_delete")
        .statement()
        .await
        .unwrap();
    laravel::db::query!("DELETE FROM audit_events WHERE seq = (SELECT MAX(seq) FROM audit_events)")
        .delete()
        .await
        .unwrap();
    let report = app::services::audit::verify(None).await.unwrap();
    assert!(
        report.problems.iter().any(|p| p.contains("truncated")),
        "{:?}",
        report.problems
    );
}

#[laravel::test(app = node)]
async fn repeated_bad_passwords_lock_the_account(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let device = world.node.client(Some(&alice.identity));
    for _ in 0..5 {
        device
            .post(
                "/api/v1/auth/login",
                json!({"username": "alice", "password": "wrong-password-1"}),
            )
            .await
            .expect(401);
    }
    let locked = device
        .post("/api/v1/auth/login", json!({"username": "alice", "password": PASSWORD}))
        .await;
    locked.expect(429);
    assert!(locked.json()["retryable"].as_bool().unwrap());
    app.travel(16.minutes());
    device
        .post("/api/v1/auth/login", json!({"username": "alice", "password": PASSWORD}))
        .await
        .expect(200);
    app.travel_back();
}

async fn sign_in(client: &crate::support::Client, username: &str) -> TokenPair {
    let login = client
        .post(
            "/api/v1/auth/login",
            json!({"username": username, "password": PASSWORD}),
        )
        .await;
    serde_json::from_slice(&login.expect(200).body).unwrap()
}

async fn refresh(client: &crate::support::Client, token: &str) -> crate::support::Resp {
    client
        .post("/api/v1/auth/refresh", json!({"refreshToken": token}))
        .await
}

fn pair(response: &crate::support::Resp) -> TokenPair {
    serde_json::from_slice(&response.expect(200).body).unwrap()
}

/// A refresh whose response was lost can be repeated for a few seconds: the same successor comes
/// back, so there is never a second usable token. A repeat does not extend the window.
#[laravel::test(app = node)]
async fn a_lost_refresh_response_can_be_fetched_again_briefly(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let device = world.node.client(Some(&alice.identity));
    let first = sign_in(&device, "alice").await;
    let second = pair(&refresh(&device, &first.refresh_token).await);
    app.travel(6.seconds());
    let again = pair(&refresh(&device, &first.refresh_token).await);
    assert_eq!(
        again.refresh_token, second.refresh_token,
        "one successor, not a second branch"
    );
    device
        .with_token(&again.access_token)
        .get("/api/v1/me")
        .await
        .expect(200);
    let audited = laravel::db::query!(
        "SELECT COUNT(*) FROM audit_events WHERE type = 'auth.refresh' AND event LIKE '%REFRESH_REPLAY%'"
    )
    .scalar::<i64>()
    .await
    .unwrap();
    assert_eq!(audited, Some(1));

    app.travel(6.seconds());
    let late = refresh(&device, &first.refresh_token).await;
    late.expect(401);
    assert_eq!(late.code(), "refresh_reused", "12 s after the first use");
    refresh(&device, &second.refresh_token).await.expect(401);
}

/// Inside the window every other check still applies: the successor must be unused, the
/// certificate must be the same and the session must be alive.
#[laravel::test(app = node)]
async fn the_refresh_replay_window_keeps_every_other_check(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let device = world.node.client(Some(&alice.identity));

    // The successor was already used: the old token is a reuse, window or not.
    let first = sign_in(&device, "alice").await;
    let second = pair(&refresh(&device, &first.refresh_token).await);
    let third = pair(&refresh(&device, &second.refresh_token).await);
    let reuse = refresh(&device, &first.refresh_token).await;
    reuse.expect(401);
    assert_eq!(reuse.code(), "refresh_reused");
    refresh(&device, &third.refresh_token).await.expect(401);

    // Another certificate never gets the successor.
    let first = sign_in(&device, "alice").await;
    pair(&refresh(&device, &first.refresh_token).await);
    let other = refresh(&world.node.client(Some(&bob.identity)), &first.refresh_token).await;
    other.expect(401);
    assert_eq!(other.code(), "session_ended");

    // Ending the session closes the window.
    world
        .admin
        .post(
            &format!("/api/v1/admin/users/{}/revoke-sessions", alice.user_id),
            json!({}),
        )
        .await;
    let ended = refresh(&device, &first.refresh_token).await;
    ended.expect(401);
    assert_eq!(ended.code(), "session_ended");
}
