//! ADR 0005 E01–E05: CSR enrollment signed on the edge by the constrained issuing CA.

use guide_contracts::{ChallengeView, EnrollRequest, EnrollmentStatus, POLL_SECRET_HEADER, TokenPair};
use guide_crypto::DeviceKeys;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use laravel::testing::prelude::*;
use serde_json::json;

use crate::support::{Client, Identity, PASSWORD, World};

fn node() -> Application {
    app::testing::node()
}

struct CsrDevice {
    device_id: String,
    enrollment_id: String,
    poll_secret: String,
    key_fingerprint: String,
    tls_key: String,
    keys: DeviceKeys,
}

/// Steps 4–6: keys on the device, CSR, enroll without a client certificate.
async fn enroll_csr(world: &World, user_id: &str, username: &str) -> CsrDevice {
    let code = world
        .admin
        .post("/api/v1/admin/enrollments", json!({"userId": user_id}))
        .await;
    code.expect(201);
    let code = code.json()["code"].as_str().unwrap().to_string();
    let anonymous = world.node.client(None);
    // RSA generation is slow on a loaded machine: before the challenge, which expires.
    let keys = DeviceKeys::generate();
    let challenge = anonymous.post("/api/v1/devices/challenge", json!({})).await;
    challenge.expect(201);
    let challenge: ChallengeView = serde_json::from_slice(&challenge.body).unwrap();
    // The CSR's subject is ignored: the edge assigns CN = device id.
    let (csr, tls_key) = guide_pki::device_csr("CN chosen by the client").unwrap();
    let binding = guide_pki::csr_fingerprint(&csr).unwrap();
    let proof = keys.sign(&guide_crypto::enroll_challenge_bytes(&challenge.challenge, &binding).unwrap());
    let request = EnrollRequest {
        code,
        username: username.into(),
        password: PASSWORD.into(),
        device_name: format!("{username}-laptop"),
        sign_public_key: keys.sign_public_b64(),
        wrap_public_key: keys.wrap_public_b64(),
        challenge_id: challenge.challenge_id,
        challenge_signature: proof,
        csr: Some(csr),
    };
    let enrolled = anonymous
        .post("/api/v1/devices/enroll", serde_json::to_value(&request).unwrap())
        .await;
    enrolled.expect(202);
    let body = enrolled.json();
    assert_eq!(body["status"], "PENDING");
    let key_fingerprint = guide_crypto::key_fingerprint(&keys.sign_public_b64(), &keys.wrap_public_b64()).unwrap();
    assert_eq!(body["keyFingerprint"], key_fingerprint);
    CsrDevice {
        device_id: body["deviceId"].as_str().unwrap().into(),
        enrollment_id: body["enrollmentId"].as_str().unwrap().into(),
        poll_secret: body["pollSecret"].as_str().unwrap().into(),
        key_fingerprint,
        tls_key,
        keys,
    }
}

async fn poll(client: &Client, device: &CsrDevice, secret: &str) -> crate::support::Resp {
    client
        .send(
            "GET",
            &format!("/api/v1/devices/enrollment/{}", device.enrollment_id),
            &[(POLL_SECRET_HEADER, secret)],
            Vec::new(),
        )
        .await
}

/// The identity a device presents after approval: leaf + issuing CA certificate, and its key.
fn identity_from(status: &EnrollmentStatus, tls_key: &str) -> Identity {
    let leaf = status.certificate_pem.clone().expect("certificate");
    let chain = status.chain_pem.clone().expect("chain");
    let intermediate = chain
        .split_inclusive("-----END CERTIFICATE-----\n")
        .next()
        .unwrap()
        .to_string();
    Identity {
        fingerprint: guide_pki::fingerprint_pem(&leaf).unwrap(),
        cert: format!("{leaf}{intermediate}"),
        key: tls_key.into(),
    }
}

async fn approved(world: &World, user: &str) -> (CsrDevice, Identity) {
    let user_id = world.user(user).await;
    let device = enroll_csr(world, &user_id, user).await;
    world.approve_with(&device.device_id, &device.key_fingerprint).await;
    let status = poll(&world.node.client(None), &device, &device.poll_secret).await;
    status.expect(200);
    let status: EnrollmentStatus = serde_json::from_slice(&status.body).unwrap();
    let identity = identity_from(&status, &device.tls_key);
    (device, identity)
}

/// A GET that reports failure instead of panicking (a refused client certificate surfaces on
/// the first read in TLS 1.3).
async fn try_get(client: &Client, path: &str) -> Result<u16, String> {
    let tls = client.connect().await.map_err(|e| e.to_string())?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let request = hyper::Request::builder()
        .method("GET")
        .uri(path)
        .header("host", "localhost")
        .header(
            "authorization",
            format!("Bearer {}", client.token.clone().unwrap_or_default()),
        )
        .body(Full::new(axum::body::Bytes::new()))
        .unwrap();
    let response = sender.send_request(request).await.map_err(|e| e.to_string())?;
    let status = response.status().as_u16();
    let _ = response.into_body().collect().await;
    Ok(status)
}

#[laravel::test(app = node)]
async fn e01_csr_enrollment_without_certificate_until_approval(app: Application) {
    let world = World::new(&app).await;
    let user_id = world.user("alice").await;
    let device = enroll_csr(&world, &user_id, "alice").await;
    let anonymous = world.node.client(None);

    let pending = poll(&anonymous, &device, &device.poll_secret).await;
    pending.expect(200);
    assert_eq!(pending.json()["state"], "PENDING");
    assert!(
        pending.json().get("certificatePem").is_none(),
        "no certificate before approval"
    );
    assert_eq!(
        laravel::db::query!("SELECT COUNT(*) FROM device_certificates")
            .scalar::<i64>()
            .await
            .unwrap(),
        Some(0)
    );
    // Wrong secret and unknown id are indistinguishable.
    poll(&anonymous, &device, "gps_wrong").await.expect(404);
    let unknown = anonymous
        .send(
            "GET",
            &format!("/api/v1/devices/enrollment/{}", uuid::Uuid::new_v4()),
            &[(POLL_SECRET_HEADER, &device.poll_secret)],
            Vec::new(),
        )
        .await;
    unknown.expect(404);
    // The administrator sees the pending CSR with the key fingerprint to compare.
    let list = world.admin.get("/api/v1/admin/enrollments/pending").await;
    list.expect(200);
    assert_eq!(list.json()[0]["keyFingerprint"], device.key_fingerprint);
    // Approval still requires the matching fingerprint (F-01); a mismatch issues nothing.
    let wrong = world
        .admin
        .patch(
            &format!("/api/v1/admin/devices/{}", device.device_id),
            json!({"action": "approve", "keyFingerprint": "AAAA"}),
        )
        .await;
    wrong.expect(409);
    assert_eq!(
        poll(&anonymous, &device, &device.poll_secret).await.json()["state"],
        "PENDING"
    );

    // A CSR whose proof binds another CSR is refused.
    let code = world
        .admin
        .post("/api/v1/admin/enrollments", json!({"userId": user_id}))
        .await
        .json()["code"]
        .as_str()
        .unwrap()
        .to_string();
    let keys = DeviceKeys::generate();
    let challenge: ChallengeView =
        serde_json::from_slice(&anonymous.post("/api/v1/devices/challenge", json!({})).await.body).unwrap();
    let (csr_a, _) = guide_pki::device_csr("a").unwrap();
    let (csr_b, _) = guide_pki::device_csr("b").unwrap();
    let proof = keys.sign(
        &guide_crypto::enroll_challenge_bytes(&challenge.challenge, &guide_pki::csr_fingerprint(&csr_a).unwrap())
            .unwrap(),
    );
    let swapped = EnrollRequest {
        code,
        username: "alice".into(),
        password: PASSWORD.into(),
        device_name: "other".into(),
        sign_public_key: keys.sign_public_b64(),
        wrap_public_key: keys.wrap_public_b64(),
        challenge_id: challenge.challenge_id,
        challenge_signature: proof,
        csr: Some(csr_b),
    };
    let refused = anonymous
        .post("/api/v1/devices/enroll", serde_json::to_value(&swapped).unwrap())
        .await;
    refused.expect(403);
    assert_eq!(refused.code(), "invalid_proof");
    // Garbage CSR.
    let mut garbage = swapped.clone();
    garbage.csr = Some("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n".into());
    let bad = anonymous
        .post("/api/v1/devices/enroll", serde_json::to_value(&garbage).unwrap())
        .await;
    bad.expect(400);
    assert_eq!(bad.code(), "invalid_csr");
}

#[laravel::test(app = node)]
async fn e02_approval_issues_certificate_and_mtls_login_works(app: Application) {
    let world = World::new(&app).await;
    let (device, identity) = approved(&world, "alice").await;
    let status = poll(&world.node.client(None), &device, &device.poll_secret).await;
    assert_eq!(status.json()["state"], "APPROVED");
    // 90 days, CN = device id, bound to the device record.
    let info = guide_pki::cert_info_pem(&identity.cert).unwrap();
    let days = (info.not_after - laravel::now().timestamp().as_second()) / 86400;
    assert!((88..=90).contains(&days), "{days} days");
    let bound = laravel::db::query!("SELECT cert_fingerprint FROM devices WHERE id = {device.device_id}")
        .scalar::<String>()
        .await
        .unwrap();
    assert_eq!(bound.as_deref(), Some(identity.fingerprint.as_str()));

    let client = world.node.client(Some(&identity));
    let login = client
        .post("/api/v1/auth/login", json!({"username": "alice", "password": PASSWORD}))
        .await;
    login.expect(200);
    let tokens: TokenPair = serde_json::from_slice(&login.body).unwrap();
    let me = client.with_token(&tokens.access_token).get("/api/v1/me").await;
    me.expect(200);
    assert_eq!(me.json()["deviceId"], device.device_id);
    assert_eq!(me.json()["deviceStatus"], "ACTIVE");
    let issued = laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE type = 'device.certificate.issue'")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(issued, Some(1));
    let report = app::services::audit::verify(None).await.unwrap();
    assert!(report.ok(), "{:?}", report.problems);
}

/// E03 is proven at the certificate level in `guide-pki` (server certificates and sub-CAs under
/// the issuing CA fail verification). Here: the issuing CA's root does not make the edge accept
/// a client certificate from an unrelated CA, and the panel status exposes no key material.
#[laravel::test(app = node)]
async fn e03_issuing_ca_status_and_foreign_chain(app: Application) {
    let world = World::new(&app).await;
    let status = world.admin.get("/api/v1/admin/pki").await;
    status.expect(200);
    assert_eq!(status.json()["configured"], true);
    assert!(!status.body.windows(7).any(|w| w == b"PRIVATE"));
    let rogue_root = guide_pki::Ca::generate_root("Rogue").unwrap();
    let rogue = rogue_root
        .issue_intermediate("Rogue issuing", &["guide.test"], 30)
        .unwrap();
    let (csr, key) = guide_pki::device_csr("x").unwrap();
    let leaf = rogue.sign_device_csr(&csr, "x").unwrap();
    let foreign = Identity {
        fingerprint: leaf.fingerprint.clone(),
        cert: format!("{}{}", leaf.cert_pem, rogue.cert_pem),
        key,
    };
    assert!(
        try_get(&world.node.client(Some(&foreign)), "/api/v1/health/live")
            .await
            .is_err()
    );

    // Console: offline root, then the constrained issuing CA (key 0600, never overwritten).
    let ca_dir = std::env::temp_dir()
        .join("guide-tests")
        .join(format!("root-{}", uuid::Uuid::new_v4()));
    let out = std::env::temp_dir()
        .join("guide-tests")
        .join(format!("issuing-{}", uuid::Uuid::new_v4()));
    let (cert, key) = (out.join("issuing.crt"), out.join("issuing.key"));
    app.command(&format!("pki:init --root --ca-dir {}", ca_dir.display()))
        .await
        .assert_successful();
    let issue = format!(
        "pki:issue-intermediate --ca-dir {} --domain guide.test --days 365 --out-cert {} --out-key {}",
        ca_dir.display(),
        cert.display(),
        key.display()
    );
    app.command(&issue).await.assert_successful();
    app.command(&issue).await.assert_failed();
    app.command(&format!(
        "pki:issue-intermediate --ca-dir {} --days 400 --out-cert {}.x --out-key {}.x",
        ca_dir.display(),
        cert.display(),
        key.display()
    ))
    .await
    .assert_failed();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let loaded = guide_pki::IssuingCa::load(&cert, &key).unwrap();
    assert_eq!(guide_pki::cert_info_pem(&loaded.cert_pem).unwrap().path_len, Some(0));
    let _ = std::fs::remove_dir_all(&ca_dir);
    let _ = std::fs::remove_dir_all(&out);
}

#[laravel::test(app = node)]
async fn e04_revoked_device_is_refused_and_listed_in_crl(app: Application) {
    let world = World::new(&app).await;
    let (device, identity) = approved(&world, "alice").await;
    let client = world.node.client(Some(&identity)).login("alice").await;
    assert_eq!(try_get(&client, "/api/v1/me").await, Ok(200));
    let serial = laravel::db::query!("SELECT serial_hex FROM device_certificates WHERE device_id = {device.device_id}")
        .scalar::<String>()
        .await
        .unwrap()
        .unwrap();

    world
        .admin
        .patch(
            &format!("/api/v1/admin/devices/{}", device.device_id),
            json!({"action": "revoke"}),
        )
        .await
        .expect(200);

    let crl = world.node.client(None).get("/pki/crl").await;
    crl.expect(200);
    let crl = String::from_utf8(crl.body.to_vec()).unwrap();
    assert!(guide_pki::crl_serials(&crl).unwrap().contains(&serial));
    world.node.client(None).get("/api/v1/pki/crl").await.expect(200);
    // The CRL is signed by the issuing CA and refuses the certificate in a fresh verifier too.
    guide_pki::verify_client_chain(&world.pki.root.cert_pem, &identity.cert, &[]).unwrap();
    assert!(
        guide_pki::verify_client_chain(&world.pki.root.cert_pem, &identity.cert, std::slice::from_ref(&crl)).is_err()
    );
    // New handshakes with the revoked certificate fail at the TLS layer.
    assert!(
        try_get(&client, "/api/v1/me").await.is_err(),
        "revoked certificate must not get through"
    );
    assert!(
        try_get(&world.node.client(Some(&identity)), "/api/v1/health/live")
            .await
            .is_err()
    );
    // The legacy-CA administrator certificate (no covering CRL) is unaffected.
    world.admin.get("/api/v1/admin/devices").await.expect(200);
}

#[laravel::test(app = node)]
async fn e05_renewal_over_mtls(app: Application) {
    let world = World::new(&app).await;
    let (device, identity) = approved(&world, "alice").await;
    let client = world.node.client(Some(&identity)).login("alice").await;

    let (csr, key) = guide_pki::device_csr("renew").unwrap();
    let renewed = client.post("/api/v1/devices/me/certificate", json!({"csr": csr})).await;
    renewed.expect(201);
    let status: EnrollmentStatus = serde_json::from_slice(&renewed.body).unwrap();
    let fresh = identity_from(&status, &key);
    assert_ne!(fresh.fingerprint, identity.fingerprint);
    let bound = laravel::db::query!("SELECT cert_fingerprint FROM devices WHERE id = {device.device_id}")
        .scalar::<String>()
        .await
        .unwrap();
    assert_eq!(bound.as_deref(), Some(fresh.fingerprint.as_str()));

    // The new certificate logs in; the replaced one is revoked.
    let me = world
        .node
        .client(Some(&fresh))
        .login("alice")
        .await
        .get("/api/v1/me")
        .await;
    me.expect(200);
    assert_eq!(me.json()["deviceId"], device.device_id);
    assert!(try_get(&client, "/api/v1/me").await.is_err());
    // Renewal needs a session: an anonymous client cannot renew.
    world
        .node
        .client(None)
        .post("/api/v1/devices/me/certificate", json!({"csr": csr}))
        .await
        .expect(401);
}

/// ADR 0008: the renewal response is lost. The old certificate is already revoked, so the device
/// fetches the same certificate without a client certificate, proving its signing key over the
/// same CSR; a wrong signature, another CSR, a later replaced certificate or an expired window
/// all get the same 404. A replayed renewal never issues a second certificate.
#[laravel::test(app = node)]
async fn e06_lost_renewal_response_is_recovered_idempotently(app: Application) {
    let world = World::new(&app).await;
    let (device, identity) = approved(&world, "alice").await;
    let client = world.node.client(Some(&identity)).login("alice").await;
    let (csr, key) = guide_pki::device_csr("renew").unwrap();
    let renewed = client.post("/api/v1/devices/me/certificate", json!({"csr": csr})).await;
    renewed.expect(201);
    let first: EnrollmentStatus = serde_json::from_slice(&renewed.body).unwrap();
    // Response "lost": the old certificate no longer gets through TLS.
    assert!(try_get(&client, "/api/v1/me").await.is_err());

    let device_id: uuid::Uuid = device.device_id.parse().unwrap();
    let csr_fp = guide_pki::csr_fingerprint(&csr).unwrap();
    let recover = |csr: &str, signature: String| json!({"deviceId": device_id, "csr": csr, "signature": signature});
    let good = device
        .keys
        .sign(&guide_contracts::renewal_recover_bytes(device_id, &csr_fp));
    let anonymous = world.node.client(None);
    let again = anonymous
        .post("/api/v1/devices/certificate/recover", recover(&csr, good.clone()))
        .await;
    again.expect(200);
    let again: EnrollmentStatus = serde_json::from_slice(&again.body).unwrap();
    assert_eq!(
        again.certificate_pem, first.certificate_pem,
        "same CSR, same certificate"
    );
    let issued = laravel::db::query!("SELECT COUNT(*) FROM certificate_renewals WHERE device_id = {device.device_id}")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(issued, Some(1));
    let fresh = identity_from(&again, &key);
    world
        .node
        .client(Some(&fresh))
        .login("alice")
        .await
        .get("/api/v1/me")
        .await
        .expect(200);

    let stranger = DeviceKeys::generate().sign(&guide_contracts::renewal_recover_bytes(device_id, &csr_fp));
    anonymous
        .post("/api/v1/devices/certificate/recover", recover(&csr, stranger))
        .await
        .expect(404);
    let (other_csr, _) = guide_pki::device_csr("other").unwrap();
    let other_fp = guide_pki::csr_fingerprint(&other_csr).unwrap();
    let other_sig = device
        .keys
        .sign(&guide_contracts::renewal_recover_bytes(device_id, &other_fp));
    anonymous
        .post("/api/v1/devices/certificate/recover", recover(&other_csr, other_sig))
        .await
        .expect(404);

    // Past the 5 minute window the renewal is no longer handed out.
    app.travel((guide_contracts::RENEWAL_REPLAY_WINDOW_SECS + 1).seconds());
    anonymous
        .post("/api/v1/devices/certificate/recover", recover(&csr, good))
        .await
        .expect(404);
    app.travel_back();
}

/// Put a new issuing CA in place, as the yearly change does, and start the edge again.
async fn switch_ca(app: &Application, world: &mut World, days: i64) -> guide_pki::IssuingCa {
    let issuing = world
        .pki
        .root
        .issue_intermediate("GUIDE Test Issuing CA", &["guide.test"], days)
        .unwrap();
    let keys = app::services::support::data_dir().join("keys");
    for name in ["issuing-ca.crt", "issuing-ca.key"] {
        std::fs::remove_file(keys.join(name)).unwrap();
    }
    issuing
        .save(&keys.join("issuing-ca.crt"), &keys.join("issuing-ca.key"))
        .unwrap();
    let new = crate::support::Node::start(app, &world.pki).await;
    world.admin.addr = new.addr;
    std::mem::replace(&mut world.node, new).stop().await;
    issuing
}

async fn renew(client: &Client) -> (crate::support::Resp, String) {
    let (csr, key) = guide_pki::device_csr("renewal").unwrap();
    let response = client.post("/api/v1/devices/me/certificate", json!({"csr": csr})).await;
    (response, key)
}

/// pki-2: after the issuing CA changes, devices of the old one connect, sign in and renew; a
/// device revoked before the change stays out.
#[laravel::test(app = node)]
async fn devices_of_the_previous_issuing_ca_keep_working(app: Application) {
    let mut world = World::new(&app).await;
    let (_, alice) = approved(&world, "alice").await;
    let (bob_device, bob) = approved(&world, "bob").await;
    world
        .admin
        .patch(
            &format!("/api/v1/admin/devices/{}", bob_device.device_id),
            json!({"action": "revoke"}),
        )
        .await
        .expect(200);
    let ca = switch_ca(&app, &mut world, 365).await;

    let client = world.node.client(Some(&alice)).login("alice").await;
    let (renewed, key) = renew(&client).await;
    renewed.expect(201);
    let status: EnrollmentStatus = serde_json::from_slice(&renewed.body).unwrap();
    let next = identity_from(&status, &key);
    assert!(next.cert.contains(ca.cert_pem.trim()), "signed by the new CA");
    world.node.client(Some(&next)).login("alice").await;

    // The handshake no longer knows bob's certificate; the edge itself still refuses it.
    let refused = world
        .node
        .client(Some(&bob))
        .post("/api/v1/auth/login", json!({"username": "bob", "password": PASSWORD}))
        .await;
    refused.expect(401);
    assert_eq!(refused.code(), "certificate_revoked");
    // Neither his serial nor alice's old one belongs in the new CA's list.
    let crl = world.node.client(None).get("/api/v1/pki/crl").await;
    crl.expect(200);
    let crl = String::from_utf8(crl.body.to_vec()).unwrap();
    let revoked = laravel::db::query!("SELECT COUNT(*) FROM device_certificates WHERE revoked_at IS NOT NULL")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(revoked, Some(2));
    assert!(guide_pki::crl_serials(&crl).unwrap().is_empty());
}

/// pki-6: near the end of the issuing CA a certificate ends with it, and renewing again and again
/// is refused with its own code.
#[laravel::test(app = node)]
async fn a_short_lived_issuing_ca_caps_certificates_and_renewals(app: Application) {
    let mut world = World::new(&app).await;
    let (_, long) = approved(&world, "bob").await;
    let ca = switch_ca(&app, &mut world, 20).await;
    let (device, identity) = approved(&world, "alice").await;
    let leaf_end = guide_pki::cert_info_pem(&identity.cert).unwrap().not_after;
    assert_eq!(leaf_end, ca.not_after().unwrap());
    let devices = world.admin.get("/api/v1/admin/devices").await.json();
    let row = devices
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == device.device_id)
        .unwrap()
        .clone();
    assert_eq!(row["certNotAfter"], leaf_end * 1000);

    let client = world.node.client(Some(&identity)).login("alice").await;
    for _ in 0..3 {
        let (refused, _) = renew(&client).await;
        refused.expect(409);
        assert_eq!(refused.code(), "renewal_not_longer");
    }
    client.get("/api/v1/me").await.expect(200);
    // A certificate that outlives the new CA is not replaced by a shorter one either.
    let client = world.node.client(Some(&long)).login("bob").await;
    renew(&client).await.0.expect(409);
    // One that ends well before the CA is.
    laravel::db::query!(
        "UPDATE device_certificates SET not_after = not_after - 15 * 86400 WHERE device_id = {device.device_id}"
    )
    .update()
    .await
    .unwrap();
    let client = world.node.client(Some(&identity)).login("alice").await;
    renew(&client).await.0.expect(201);
}

/// Expiry shows as days left and a warning, never as an unready node; an expired issuing CA refuses
/// approvals with its own code.
#[laravel::test(app = node)]
async fn expiry_is_announced_and_an_expired_issuing_ca_refuses_approval(app: Application) {
    use app::services::health;
    let mut world = World::new(&app).await;
    let user_id = world.user("alice").await;
    let device = enroll_csr(&world, &user_id, "alice").await;
    let warned = health::check_expiries().await.unwrap();
    assert!(!warned.contains(&"issuingCa"), "{warned:?}");
    switch_ca(&app, &mut world, 20).await;
    let days = async |name: &str| {
        let ends = health::certificate_ends().await.unwrap();
        ends.into_iter().find(|c| c.name == name).unwrap().days_left
    };
    assert_eq!(days("issuingCa").await, Some(19), "whole days left");
    assert!(days("issuingRoot").await > Some(365));
    assert!(
        days("adminBrowser").await > Some(360),
        "read when the administrator signed in"
    );
    // Checked once a day, then warned once for each step.
    assert!(health::check_expiries().await.unwrap().is_empty());
    app.travel(1.days());
    assert_eq!(health::check_expiries().await.unwrap(), ["issuingCa"]);
    app.travel(2.days());
    assert!(health::check_expiries().await.unwrap().is_empty());
    app.travel(14.days());
    assert_eq!(health::check_expiries().await.unwrap(), ["issuingCa"]);
    app::transfers::cleanup::run_once().await.unwrap();
    app::transfers::cleanup::set_enabled(true);
    let (ok, body) = health::ready().await;
    assert!(ok, "{body}");

    let metrics = health::metrics().await.unwrap();
    assert!(
        metrics["certificates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "issuingCa" && c["daysLeft"] == 2)
    );
    assert_eq!(metrics["lastBackupAt"], json!(null));
    assert_eq!(metrics["ldap"]["enabled"], false);

    app.travel(21.days());
    assert!(days("issuingCa").await < Some(0));
    let refused = app::services::identity::update_device(
        "console",
        &device.device_id,
        serde_json::from_value(json!({"action": "approve", "keyFingerprint": device.key_fingerprint})).unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!((refused.status.as_u16(), refused.code), (503, "issuing_ca_expired"));
    app.travel_back();
}

/// Earlier versions signed certificates that outlive their CA; the end written in such a certificate
/// says nothing about when it stops working. After a CA change its device gets one of the new CA,
/// also when that one ends earlier on paper, and only once.
#[laravel::test(app = node)]
async fn a_certificate_of_an_earlier_version_can_always_move_to_the_new_ca(app: Application) {
    let mut world = World::new(&app).await;
    let (device, identity) = approved(&world, "alice").await;
    laravel::db::query!(
        "UPDATE device_certificates SET issuer_fingerprint = NULL WHERE device_id = {device.device_id}"
    )
    .update()
    .await
    .unwrap();
    let ca = switch_ca(&app, &mut world, 60).await;
    let client = world.node.client(Some(&identity)).login("alice").await;
    let (renewed, key) = renew(&client).await;
    renewed.expect(201);
    let status: EnrollmentStatus = serde_json::from_slice(&renewed.body).unwrap();
    let next = identity_from(&status, &key);
    assert_eq!(
        guide_pki::cert_info_pem(&next.cert).unwrap().not_after,
        ca.not_after().unwrap()
    );
    let client = world.node.client(Some(&next)).login("alice").await;
    let (again, _) = renew(&client).await;
    again.expect(409);
    assert_eq!(again.code(), "renewal_not_longer");
}

/// TLS checks a certificate only when the connection starts. A connection that outlives it gets
/// nothing more, above all no new certificate, and is closed; an open socket ends as well.
#[laravel::test(app = node)]
async fn an_expired_certificate_ends_connections_that_outlive_it(app: Application) {
    use futures_util::StreamExt;
    let world = World::new(&app).await;
    let (device, identity) = approved(&world, "alice").await;
    let end = guide_pki::cert_info_pem(&identity.cert).unwrap().not_after * 1000;
    let left = (end - laravel::now().timestamp().as_millisecond()) / 1000;
    app.travel((left - 60).seconds());
    let client = world.node.client(Some(&identity)).login("alice").await;
    client.get("/api/v1/me").await.expect(200);
    let member = crate::support::Member {
        user_id: String::new(),
        username: "alice".into(),
        device_id: device.device_id.clone(),
        keys: device.keys,
        identity,
        client: client.clone(),
    };
    let mut socket = crate::transfers::ws_connect(&world.node, &member).await;

    app.travel(120.seconds());
    let (renewed, _) = renew(&client).await;
    renewed.expect(401);
    assert_eq!(renewed.code(), "certificate_expired");
    assert_eq!(renewed.headers["connection"], "close", "the next request meets TLS");
    let me = client.get("/api/v1/me").await;
    assert_eq!((me.status, me.code().as_str()), (401, "certificate_expired"));
    let issued = laravel::db::query!("SELECT COUNT(*) FROM device_certificates")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(issued, Some(1));
    // Without `session.revoked`: the client reconnects and learns the reason from TLS, instead of
    // asking for a password that cannot help.
    let rest = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut texts = Vec::new();
        while let Some(Ok(message)) = socket.next().await {
            match message {
                tokio_tungstenite::tungstenite::Message::Text(text) => texts.push(text.to_string()),
                tokio_tungstenite::tungstenite::Message::Close(_) => break,
                _ => {}
            }
        }
        texts
    })
    .await
    .expect("the socket is closed");
    // The tests of this process share the hub: a policy changed in another one is announced here too.
    let rest: Vec<_> = rest.iter().filter(|t| !t.contains("\"policy.changed\"")).collect();
    assert!(rest.is_empty(), "{rest:?}");
    app.travel_back();
}

/// The same for the administrator's browser certificate, on the panel and in the API.
#[laravel::test(app = node)]
async fn an_expired_browser_certificate_does_not_open_the_panel(app: Application) {
    let world = World::new(&app).await;
    world.admin.get("/admin/login").await.expect(200);
    app.travel(366.days());
    let page = world.admin.get("/admin/login").await;
    page.expect(403);
    assert!(String::from_utf8_lossy(&page.body).contains("süresi doldu"));
    let login = world
        .admin
        .post("/api/v1/auth/login", json!({"username": "admin", "password": PASSWORD}))
        .await;
    assert_eq!((login.status, login.code().as_str()), (401, "certificate_expired"));
    app.travel_back();
}

/// The answer to a renewal is lost and the issuing CA changes before the device asks again: it gets
/// its certificate with the chain that signed it, and can connect.
#[laravel::test(app = node)]
async fn a_renewal_recovered_after_a_ca_change_comes_with_its_own_chain(app: Application) {
    let mut world = World::new(&app).await;
    let (device, identity) = approved(&world, "alice").await;
    let client = world.node.client(Some(&identity)).login("alice").await;
    let (csr, key) = guide_pki::device_csr("renew").unwrap();
    client
        .post("/api/v1/devices/me/certificate", json!({"csr": csr}))
        .await
        .expect(201);
    let old_chain = world.pki.issuing.chain_pem.clone();
    switch_ca(&app, &mut world, 365).await;

    let device_id: uuid::Uuid = device.device_id.parse().unwrap();
    let signature = device.keys.sign(&guide_contracts::renewal_recover_bytes(
        device_id,
        &guide_pki::csr_fingerprint(&csr).unwrap(),
    ));
    let anonymous = world.node.client(None);
    let recover = async || {
        anonymous
            .post(
                "/api/v1/devices/certificate/recover",
                json!({"deviceId": device_id, "csr": csr, "signature": signature}),
            )
            .await
    };
    let recovered = recover().await;
    recovered.expect(200);
    let status: EnrollmentStatus = serde_json::from_slice(&recovered.body).unwrap();
    let fresh = identity_from(&status, &key);
    guide_pki::verify_client_chain(&world.pki.root.cert_pem, &fresh.cert, &[]).expect("leaf and chain belong together");
    assert_eq!(status.chain_pem.as_deref(), Some(old_chain.as_str()));
    let client = world.node.client(Some(&fresh)).login("alice").await;
    client.get("/api/v1/me").await.expect(200);
    // The same renewal asked for again over the new certificate.
    let again = client.post("/api/v1/devices/me/certificate", json!({"csr": csr})).await;
    again.expect(201);
    let again: EnrollmentStatus = serde_json::from_slice(&again.body).unwrap();
    assert_eq!(
        (again.certificate_pem, again.chain_pem),
        (status.certificate_pem, status.chain_pem)
    );
}
