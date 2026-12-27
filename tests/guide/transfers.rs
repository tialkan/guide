use futures_util::{SinkExt, StreamExt};
use guide_contracts::{Envelope, Header, RECEIPT_KIND, ReceiptBody, TransferView, chunk_count, plain_chunk_len};
use guide_crypto::{Opener, Sealer};
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

use crate::support::{Member, Node, World};

fn node() -> Application {
    app::testing::node()
}

pub(crate) fn plain(size: u64) -> Vec<u8> {
    (0..size).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect()
}

pub(crate) async fn create(world_sender: &Member, recipient: &Member, size: u64) -> TransferView {
    let response = world_sender
        .client
        .post(
            "/api/v1/transfers",
            json!({"recipientDeviceId": recipient.device_id, "sizeBytes": size, "recipientKeyVersion": 1}),
        )
        .await;
    response.expect(201);
    serde_json::from_slice(&response.body).unwrap()
}

pub(crate) struct Sealed {
    pub(crate) envelope: Envelope,
    pub(crate) chunks: Vec<Vec<u8>>,
}

pub(crate) fn seal(t: &TransferView, sender: &Member, recipient: &Member, data: &[u8]) -> Sealed {
    let header = Header {
        protocol: guide_contracts::PROTOCOL_VERSION,
        transfer_id: t.transfer_id,
        sender_user_id: t.sender_user_id,
        sender_device_id: t.sender_device_id,
        sender_key_version: t.sender_key_version,
        recipient_user_id: t.recipient_user_id,
        recipient_device_id: t.recipient_device_id,
        recipient_key_version: t.recipient_key_version,
        size_bytes: t.size_bytes,
        chunk_count: t.chunk_count,
        expires_at: t.expires_at.clone(),
        nonce_prefix: guide_crypto::random_nonce_prefix(),
    };
    let mut sealer = Sealer::new(header, &recipient.keys.wrap_public_b64()).unwrap();
    let mut chunks = Vec::new();
    let mut offset = 0usize;
    for index in 1..=t.chunk_count {
        let len = plain_chunk_len(t.size_bytes, index) as usize;
        chunks.push(sealer.seal_chunk(index, &data[offset..offset + len]).unwrap());
        offset += len;
    }
    Sealed {
        envelope: sealer.finish("rapor-ğüşiöç.pdf", &sender.keys).unwrap(),
        chunks,
    }
}

pub(crate) async fn upload(sender: &Member, t: &TransferView, sealed: &Sealed) -> TransferView {
    let id = t.transfer_id;
    let pinned = sender
        .client
        .put_json(&format!("/api/v1/transfers/{id}/envelope"), &sealed.envelope)
        .await;
    pinned.expect(200);
    let view: TransferView = serde_json::from_slice(&pinned.body).unwrap();
    assert_eq!(view.state, guide_contracts::TransferState::Uploading);
    assert_eq!(view.route, guide_contracts::Route::Store);
    for (i, chunk) in sealed.chunks.iter().enumerate() {
        let path = format!("/api/v1/transfers/{id}/chunks/{}", i + 1);
        sender
            .client
            .send(
                "PUT",
                &path,
                &[("content-type", "application/octet-stream")],
                chunk.clone(),
            )
            .await
            .expect(201);
        // Same content again is a success, not a duplicate.
        sender.client.send("PUT", &path, &[], chunk.clone()).await.expect(200);
    }
    let committed = sender
        .client
        .post(
            &format!("/api/v1/transfers/{id}/commit"),
            json!({"expectedVersion": view.version}),
        )
        .await;
    committed.expect(200);
    serde_json::from_slice(&committed.body).unwrap()
}

pub(crate) async fn show(member: &Member, id: impl std::fmt::Display) -> TransferView {
    let response = member.client.get(&format!("/api/v1/transfers/{id}")).await;
    response.expect(200);
    serde_json::from_slice(&response.body).unwrap()
}

#[laravel::test(app = node)]
async fn create_transfer_contract_example(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let body = json!({"recipientDeviceId": bob.device_id, "sizeBytes": 10_000_000u64, "recipientKeyVersion": 1});
    let key = [
        ("content-type", "application/json"),
        ("idempotency-key", "ddbd1f83-5ef7-4f6f-9876-7b27ecf0ee74"),
    ];

    let first = alice
        .client
        .send("POST", "/api/v1/transfers", &key, body.to_string().into_bytes())
        .await;
    first.expect(201);
    let view = first.json();
    assert_eq!(view["state"], "PREPARING");
    assert_eq!(view["chunkCount"], 10);
    assert_eq!(view["version"], 1);
    assert_eq!(view["senderUserId"], alice.user_id.as_str());
    assert_eq!(view["senderDeviceId"], alice.device_id.as_str());
    assert_eq!(view["recipientUserId"], bob.user_id.as_str());
    assert!(view["expiresAt"].as_str().unwrap().ends_with('Z'));

    let again = alice
        .client
        .send("POST", "/api/v1/transfers", &key, body.to_string().into_bytes())
        .await;
    again.expect(201);
    assert_eq!(again.json()["transferId"], view["transferId"]);
    let count = laravel::db::query!("SELECT COUNT(*) FROM transfers")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(count, Some(1));

    let different = json!({"recipientDeviceId": bob.device_id, "sizeBytes": 10_000_001u64, "recipientKeyVersion": 1});
    alice
        .client
        .send("POST", "/api/v1/transfers", &key, different.to_string().into_bytes())
        .await
        .expect(409);

    let too_big = alice
        .client
        .post(
            "/api/v1/transfers",
            json!({"recipientDeviceId": bob.device_id, "sizeBytes": 1_000_000_001u64, "recipientKeyVersion": 1}),
        )
        .await;
    too_big.expect(413);
    alice
        .client
        .post(
            "/api/v1/transfers",
            json!({"recipientDeviceId": bob.device_id, "sizeBytes": 1, "recipientKeyVersion": 1, "fileName": "x"}),
        )
        .await
        .expect(400);
    // Bob sees it; a third user cannot even learn it exists.
    show(&bob, view["transferId"].as_str().unwrap()).await;
    let carol = world.member("carol").await;
    carol
        .client
        .get(&format!("/api/v1/transfers/{}", view["transferId"].as_str().unwrap()))
        .await
        .expect(404);
    // Wrong key version is a conflict; unknown device is hidden.
    alice
        .client
        .post(
            "/api/v1/transfers",
            json!({"recipientDeviceId": bob.device_id, "sizeBytes": 1, "recipientKeyVersion": 2}),
        )
        .await
        .expect(409);
    alice
        .client
        .post(
            "/api/v1/transfers",
            json!({"recipientDeviceId": uuid::Uuid::new_v4(), "sizeBytes": 1, "recipientKeyVersion": 1}),
        )
        .await
        .expect(404);
}

/// K2 / T06 core: offline recipient, STORE queue, sender gone, edge restarted on the same DB and
/// data directory, recipient downloads, verifies, signs a receipt, cleanup removes the queue.
#[laravel::test(app = node)]
async fn offline_store_delivery_survives_restart_and_is_cleaned(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let size = 2 * guide_contracts::CHUNK_SIZE + 12_345;
    let data = plain(size);
    let t = create(&alice, &bob, size).await;
    assert_eq!(t.chunk_count, chunk_count(size));
    let sealed = seal(&t, &alice, &bob, &data);
    let queued = upload(&alice, &t, &sealed).await;
    assert_eq!(queued.state, guide_contracts::TransferState::Queued);
    assert_eq!(queued.stored_chunks, vec![1, 2, 3]);
    let data_dir = app::config::guide::Guide::current().data_dir();
    let objects = data_dir.join("queue/objects").join(t.transfer_id.to_string());
    assert_eq!(std::fs::read_dir(&objects).unwrap().count(), 3);

    // Stop the edge and start a new application instance on the same database and directory.
    let World { pki, node, .. } = world;
    node.stop().await;
    let restarted = app::testing::node_in(&data_dir);
    let node = Node::start(&restarted, &pki).await;
    let bob_client = node.client(Some(&bob.identity)).login("bob").await;
    let id = t.transfer_id;

    let lease = bob_client
        .post(
            &format!("/api/v1/transfers/{id}/lease"),
            json!({"kind": "download", "expectedVersion": queued.version}),
        )
        .await;
    lease.expect(200);
    let lease_id = lease.json()["leaseId"].as_str().unwrap().to_string();
    let envelope: Envelope =
        serde_json::from_slice(&bob_client.get(&format!("/api/v1/transfers/{id}/envelope")).await.body).unwrap();
    let sender_key = bob_client
        .get(&format!("/api/v1/devices/{}/keys/1", alice.device_id))
        .await
        .json();
    let (mut opener, manifest) = Opener::open(
        &envelope,
        sender_key["signPublicKey"].as_str().unwrap(),
        &bob.keys,
        t.recipient_device_id,
    )
    .unwrap();
    assert_eq!(manifest.file_name, "rapor-ğüşiöç.pdf");
    let mut received = Vec::new();
    for index in 1..=t.chunk_count {
        let path = format!("/api/v1/transfers/{id}/chunks/{index}");
        bob_client.get(&path).await.expect(409);
        let chunk = bob_client
            .send("GET", &path, &[(guide_contracts::LEASE_ID_HEADER, &lease_id)], vec![])
            .await;
        chunk.expect(200);
        received.extend(opener.open_chunk(index, &chunk.body).unwrap());
    }
    opener.finish().unwrap();
    assert_eq!(received, data);

    let receipt = guide_crypto::sign_receipt(
        &bob.keys,
        ReceiptBody {
            kind: RECEIPT_KIND.into(),
            transfer_id: id,
            envelope_hash: envelope.envelope_hash.clone(),
            recipient_device_id: t.recipient_device_id,
            saved_at: "2026-12-16T12:00:00Z".into(),
            result: "saved".into(),
        },
    )
    .unwrap();
    let delivered = bob_client
        .send(
            "POST",
            &format!("/api/v1/transfers/{id}/receipt"),
            &[("content-type", "application/json")],
            serde_json::to_vec(&receipt).unwrap(),
        )
        .await;
    delivered.expect(200);
    assert_eq!(delivered.json()["state"], "DELIVERED");
    // Replay returns the same result; the sender can read and verify the receipt.
    let replay = bob_client
        .send(
            "POST",
            &format!("/api/v1/transfers/{id}/receipt"),
            &[],
            serde_json::to_vec(&receipt).unwrap(),
        )
        .await;
    replay.expect(200);
    assert_eq!(replay.json()["receivedAt"], delivered.json()["receivedAt"]);
    let alice_client = node.client(Some(&alice.identity)).login("alice").await;
    let stored = alice_client.get(&format!("/api/v1/transfers/{id}/receipt")).await;
    stored.expect(200);
    let stored: guide_contracts::Receipt = serde_json::from_value(stored.json()["receipt"].clone()).unwrap();
    guide_crypto::verify_receipt(
        &stored,
        &bob.keys.sign_public_b64(),
        id,
        &envelope.envelope_hash,
        t.recipient_device_id,
    )
    .unwrap();
    // Delivered: content access is closed.
    bob_client
        .send(
            "GET",
            &format!("/api/v1/transfers/{id}/chunks/1"),
            &[(guide_contracts::LEASE_ID_HEADER, &lease_id)],
            vec![],
        )
        .await
        .expect(409);

    let report = restarted
        .scope(async || app::transfers::cleanup::run_once().await.unwrap())
        .await;
    assert_eq!(report.disposed, 1);
    assert!(!objects.exists(), "encrypted chunks must be gone");
    let body = laravel::db::query!("SELECT body FROM envelopes WHERE transfer_id = {id}")
        .scalar::<Option<String>>()
        .await
        .unwrap();
    assert_eq!(body, Some(None), "envelope body and wrapped key purged, hash kept");
    let chunks = laravel::db::query!("SELECT COUNT(*) FROM chunks")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(chunks, Some(0));
    let receipts = laravel::db::query!("SELECT COUNT(*) FROM receipts WHERE transfer_id = {id}")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(receipts, Some(1));
    let disposal = laravel::db::query!("SELECT verified FROM disposal_records WHERE transfer_id = {id}")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(disposal, Some(1));
    let job = laravel::db::query!("SELECT state FROM outbox WHERE kind = 'cleanup' AND transfer_id = {id}")
        .scalar::<String>()
        .await
        .unwrap();
    assert_eq!(job.as_deref(), Some("DONE"));
    let audit = app::services::audit::verify(None).await.unwrap();
    assert!(audit.ok(), "{:?}", audit.problems);
    let leaked =
        laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE event LIKE '%rapor%' OR event LIKE '%127.0.0.1%'")
            .scalar::<i64>()
            .await
            .unwrap();
    assert_eq!(leaked, Some(0));
    node.stop().await;
}

#[laravel::test(app = node)]
async fn corrupt_or_misframed_chunks_are_rejected(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let size = 5000;
    let t = create(&alice, &bob, size).await;
    let sealed = seal(&t, &alice, &bob, &plain(size));
    let id = t.transfer_id;
    // A forged envelope (signature over other bytes) never gets pinned.
    let mut forged = sealed.envelope.clone();
    forged.body.cipher_hashes[0] = guide_crypto::sha256_b64(b"other");
    alice
        .client
        .put_json(&format!("/api/v1/transfers/{id}/envelope"), &forged)
        .await
        .expect(422);
    alice
        .client
        .put_json(&format!("/api/v1/transfers/{id}/envelope"), &sealed.envelope)
        .await
        .expect(200);
    // Once pinned, a different envelope is a conflict.
    let other = seal(&t, &alice, &bob, &plain(size)).envelope;
    assert_ne!(other.envelope_hash, sealed.envelope.envelope_hash);
    alice
        .client
        .put_json(&format!("/api/v1/transfers/{id}/envelope"), &other)
        .await
        .expect(409);

    let mut bad = sealed.chunks[0].clone();
    bad[10] ^= 0x01;
    let path = format!("/api/v1/transfers/{id}/chunks/1");
    let rejected = alice.client.send("PUT", &path, &[], bad).await;
    rejected.expect(422);
    assert_eq!(rejected.code(), "chunk_hash_mismatch");
    alice
        .client
        .send("PUT", &path, &[], sealed.chunks[0][..100].to_vec())
        .await
        .expect(400);
    alice
        .client
        .send(
            "PUT",
            &format!("/api/v1/transfers/{id}/chunks/2"),
            &[],
            sealed.chunks[0].clone(),
        )
        .await
        .expect(404);
    // Recipient cannot upload, and commit without chunks is refused.
    bob.client
        .send("PUT", &path, &[], sealed.chunks[0].clone())
        .await
        .expect(403);
    let version = show(&alice, id).await.version;
    let missing = alice
        .client
        .post(
            &format!("/api/v1/transfers/{id}/commit"),
            json!({"expectedVersion": version}),
        )
        .await;
    missing.expect(409);
    assert_eq!(missing.code(), "chunks_missing");
    let stored = std::fs::read_dir(app::config::guide::Guide::current().data_dir().join("queue/objects"))
        .map(|d| d.count())
        .unwrap_or(0);
    assert_eq!(stored, 0, "rejected bytes never reach the queue");
}

/// T07: access closes exactly at expiresAt, the TTL is fixed at creation, cleanup follows.
#[laravel::test(app = node)]
async fn ttl_boundary_with_injected_clock(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    world
        .admin
        .patch("/api/v1/admin/settings", json!({"expectedVersion": 1, "ttlSecs": 300}))
        .await
        .expect(200);
    let size = 2000;
    let t = create(&alice, &bob, size).await;
    // Changing policy later does not extend existing transfers.
    world
        .admin
        .patch("/api/v1/admin/settings", json!({"expectedVersion": 2, "ttlSecs": 3600}))
        .await
        .expect(200);
    let sealed = seal(&t, &alice, &bob, &plain(size));
    let queued = upload(&alice, &t, &sealed).await;
    let expires: laravel::time::Timestamp = t.expires_at.parse().unwrap();

    app.travel_to(expires - laravel::time::SignedDuration::from_millis(1));
    assert_eq!(
        show(&bob, t.transfer_id).await.state,
        guide_contracts::TransferState::Queued
    );
    assert_eq!(show(&bob, t.transfer_id).await.expires_at, t.expires_at);

    app.travel_to(expires);
    let lease = bob
        .client
        .post(
            &format!("/api/v1/transfers/{}/lease", t.transfer_id),
            json!({"kind": "download", "expectedVersion": queued.version}),
        )
        .await;
    lease.expect(410);
    let view = show(&bob, t.transfer_id).await;
    assert_eq!(view.state, guide_contracts::TransferState::Expired);
    assert_eq!(view.reason.as_deref(), Some("TTL_EXPIRED"));

    let report = app::transfers::cleanup::run_once().await.unwrap();
    assert_eq!(report.disposed, 1);
    let dir = app::config::guide::Guide::current()
        .data_dir()
        .join("queue/objects")
        .join(t.transfer_id.to_string());
    assert!(!dir.exists());
    app.travel_back();
}

/// T09: two concurrent download leases → one winner; cancel racing a receipt → one final state.
#[laravel::test(app = node)]
async fn concurrent_leases_and_cancel_receipt_race(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let size = 3000;
    let t = create(&alice, &bob, size).await;
    let sealed = seal(&t, &alice, &bob, &plain(size));
    let queued = upload(&alice, &t, &sealed).await;
    let id = t.transfer_id;
    let body = json!({"kind": "download", "expectedVersion": queued.version});
    let path = format!("/api/v1/transfers/{id}/lease");
    let (a, b) = tokio::join!(
        bob.client.post(&path, body.clone()),
        bob.client.post(&path, body.clone())
    );
    let mut statuses = [a.status, b.status];
    statuses.sort();
    assert_eq!(statuses, [200, 409], "exactly one lease wins");
    let active = laravel::db::query!("SELECT COUNT(*) FROM leases WHERE transfer_id = {id} AND active = 1")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(active, Some(1));

    let receipt = guide_crypto::sign_receipt(
        &bob.keys,
        ReceiptBody {
            kind: RECEIPT_KIND.into(),
            transfer_id: id,
            envelope_hash: sealed.envelope.envelope_hash.clone(),
            recipient_device_id: t.recipient_device_id,
            saved_at: "2026-12-16T12:00:00Z".into(),
            result: "saved".into(),
        },
    )
    .unwrap();
    let version = show(&alice, id).await.version;
    let (cancel_path, receipt_path) = (
        format!("/api/v1/transfers/{id}/cancel"),
        format!("/api/v1/transfers/{id}/receipt"),
    );
    let (cancel, delivered) = tokio::join!(
        alice.client.post(&cancel_path, json!({"expectedVersion": version})),
        bob.client
            .send("POST", &receipt_path, &[], serde_json::to_vec(&receipt).unwrap()),
    );
    let final_state = show(&alice, id).await.state;
    let receipts = laravel::db::query!("SELECT COUNT(*) FROM receipts WHERE transfer_id = {id}")
        .scalar::<i64>()
        .await
        .unwrap()
        .unwrap();
    match final_state {
        guide_contracts::TransferState::Delivered => {
            assert_eq!(delivered.status, 200);
            assert_eq!(cancel.status, 409);
            assert_eq!(receipts, 1);
        }
        guide_contracts::TransferState::Cancelled => {
            assert_eq!(cancel.status, 200);
            assert_ne!(delivered.status, 200);
            assert_eq!(receipts, 0, "cancel won: no resurrection");
        }
        other => panic!("unexpected final state {other:?}"),
    }
    // A forged receipt (other key) is refused on a fresh transfer.
    let t2 = create(&alice, &bob, 10).await;
    let sealed2 = seal(&t2, &alice, &bob, &plain(10));
    let q2 = upload(&alice, &t2, &sealed2).await;
    bob.client
        .post(
            &format!("/api/v1/transfers/{}/lease", t2.transfer_id),
            json!({"kind": "download", "expectedVersion": q2.version}),
        )
        .await
        .expect(200);
    let forged = guide_crypto::sign_receipt(
        &alice.keys,
        ReceiptBody {
            kind: RECEIPT_KIND.into(),
            transfer_id: t2.transfer_id,
            envelope_hash: sealed2.envelope.envelope_hash.clone(),
            recipient_device_id: t2.recipient_device_id,
            saved_at: "2026-12-16T12:00:00Z".into(),
            result: "saved".into(),
        },
    )
    .unwrap();
    bob.client
        .send(
            "POST",
            &format!("/api/v1/transfers/{}/receipt", t2.transfer_id),
            &[],
            serde_json::to_vec(&forged).unwrap(),
        )
        .await
        .expect(422);
    // The sender cannot download or acknowledge.
    alice
        .client
        .post(
            &format!("/api/v1/transfers/{}/receipt", t2.transfer_id),
            serde_json::to_value(&forged).unwrap(),
        )
        .await
        .expect(403);
}

pub(crate) async fn ws_connect(
    node: &Node,
    member: &Member,
) -> tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let tls = member.client.connect().await.unwrap();
    let mut request = "wss://localhost/api/v1/ws".into_client_request().unwrap();
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {}", member.client.token.as_deref().unwrap())
            .parse()
            .unwrap(),
    );
    let _ = node;
    let (socket, _) = tokio_tungstenite::client_async(request, tls)
        .await
        .expect("websocket upgrade");
    socket
}

pub(crate) async fn next_of(
    socket: &mut tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    kind: &str,
) -> Value {
    loop {
        let event = next_event(socket).await;
        if event["type"] == kind {
            return event;
        }
    }
}

pub(crate) async fn next_event(
    socket: &mut tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
) -> Value {
    loop {
        let message = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
            .await
            .expect("event in time")
            .unwrap()
            .unwrap();
        if let Message::Text(text) = message {
            return serde_json::from_str(&text).unwrap();
        }
    }
}

/// Online recipient: NEGOTIATING, RTC relay only to the counterparty with negotiationId,
/// CONNECT_FAILED falls forward to UPLOADING/TCP and never jumps back.
#[laravel::test(app = node)]
async fn online_route_signaling_and_fallback(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let mut bob_ws = ws_connect(&world.node, &bob).await;
    let ready = json!({"v": 1, "eventId": uuid::Uuid::new_v4(), "type": "presence.ready", "payload": {}});
    bob_ws.send(Message::Text(ready.to_string().into())).await.unwrap();
    let mut alice_ws = ws_connect(&world.node, &alice).await;
    alice_ws.send(Message::Text(ready.to_string().into())).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let size = 1000;
    let t = create(&alice, &bob, size).await;
    let sealed = seal(&t, &alice, &bob, &plain(size));
    let id = t.transfer_id;
    let pinned = alice
        .client
        .put_json(&format!("/api/v1/transfers/{id}/envelope"), &sealed.envelope)
        .await;
    pinned.expect(200);
    let view: TransferView = serde_json::from_slice(&pinned.body).unwrap();
    assert_eq!(view.state, guide_contracts::TransferState::Negotiating);
    assert_eq!(view.route, guide_contracts::Route::P2p);
    let hint = next_of(&mut bob_ws, "transfer.changed").await;
    assert_eq!(hint["transferId"], id.to_string());

    // RTC without negotiationId is refused; with it, only the counterparty receives it.
    let bad = json!({"v": 1, "eventId": uuid::Uuid::new_v4(), "type": "rtc.offer", "transferId": id, "payload": {"data": "sdp"}});
    alice_ws.send(Message::Text(bad.to_string().into())).await.unwrap();
    assert_eq!(
        next_of(&mut alice_ws, "error").await["payload"]["code"],
        "negotiation_required"
    );
    let negotiation = uuid::Uuid::new_v4();
    let offer = json!({"v": 1, "eventId": uuid::Uuid::new_v4(), "type": "rtc.offer", "transferId": id, "payload": {"negotiationId": negotiation, "data": "sdp"}});
    alice_ws.send(Message::Text(offer.to_string().into())).await.unwrap();
    let relayed = next_of(&mut bob_ws, "rtc.offer").await;
    assert_eq!(relayed["type"], "rtc.offer");
    assert_eq!(relayed["payload"]["negotiationId"], negotiation.to_string());
    assert_eq!(relayed["payload"]["fromDeviceId"], alice.device_id.as_str());
    let unknown = json!({"v": 1, "eventId": uuid::Uuid::new_v4(), "type": "chunk.data", "payload": {}});
    alice_ws.send(Message::Text(unknown.to_string().into())).await.unwrap();
    assert_eq!(
        next_of(&mut alice_ws, "error").await["payload"]["code"],
        "unknown_event"
    );

    // Direct permit, then failure forward to TCP; no jump back.
    let permit = alice
        .client
        .post(
            &format!("/api/v1/transfers/{id}/lease"),
            json!({"kind": "direct", "expectedVersion": view.version}),
        )
        .await;
    permit.expect(200);
    let failed = alice
        .client
        .post(
            &format!("/api/v1/transfers/{id}/route"),
            json!({"expectedVersion": view.version, "reason": "CONNECT_FAILED"}),
        )
        .await;
    failed.expect(200);
    assert_eq!(failed.json()["state"], "UPLOADING");
    assert_eq!(failed.json()["route"], "TCP");
    let version = failed.json()["version"].as_u64().unwrap();
    let back = alice
        .client
        .post(
            &format!("/api/v1/transfers/{id}/route"),
            json!({"expectedVersion": version, "reason": "DIRECT_READY"}),
        )
        .await;
    back.expect(409);
    let stale = alice
        .client
        .post(
            &format!("/api/v1/transfers/{id}/route"),
            json!({"expectedVersion": view.version, "reason": "PROGRESS_TIMEOUT"}),
        )
        .await;
    stale.expect(409);
    // Old negotiation is closed on the signaling channel too.
    alice_ws.send(Message::Text(offer.to_string().into())).await.unwrap();
    loop {
        let event = next_event(&mut alice_ws).await;
        if event["type"] == "error" {
            assert_eq!(event["payload"]["code"], "stale_negotiation");
            break;
        }
    }

    // Revoking the session closes the live socket.
    world
        .admin
        .post(
            &format!("/api/v1/admin/users/{}/revoke-sessions", bob.user_id),
            json!({}),
        )
        .await
        .expect(204);
    loop {
        let event = next_event(&mut bob_ws).await;
        if event["type"] == "session.revoked" {
            break;
        }
    }
}

#[laravel::test(app = node)]
async fn queue_quota_exhaustion_is_507_without_false_acceptance(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": 1, "userQuotaBytes": 1000}),
        )
        .await
        .expect(200);
    let t = create(&alice, &bob, 5000).await;
    let sealed = seal(&t, &alice, &bob, &plain(5000));
    let full = alice
        .client
        .put_json(
            &format!("/api/v1/transfers/{}/envelope", t.transfer_id),
            &sealed.envelope,
        )
        .await;
    full.expect(507);
    assert!(full.json()["retryable"].as_bool().unwrap());
    assert_eq!(
        show(&alice, t.transfer_id).await.state,
        guide_contracts::TransferState::Preparing
    );
}

#[laravel::test(app = node)]
async fn startup_reconciliation_health_and_dashboard(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let anonymous = world.node.client(None);
    anonymous.get("/api/v1/health/ready").await.expect(503);
    app::transfers::cleanup::run_once().await.unwrap();
    let ready = anonymous.get("/api/v1/health/ready").await;
    ready.expect(200);
    assert_eq!(ready.json()["checks"]["cleanupWorker"], true);

    let t = create(&alice, &bob, 3000).await;
    let sealed = seal(&t, &alice, &bob, &plain(3000));
    upload(&alice, &t, &sealed).await;
    let dashboard = world.admin.get("/api/v1/admin/dashboard").await;
    dashboard.expect(200);
    assert_eq!(dashboard.json()["queue"]["count"], 1);
    assert!(dashboard.json()["temperatureC"].is_number() || dashboard.json()["temperatureC"] == "unavailable");
    alice.client.get("/api/v1/admin/dashboard").await.expect(403);

    // Simulate a crash: an orphan object, a stray temp file and a lost queued chunk.
    let queue = app::config::guide::Guide::current().data_dir().join("queue");
    let orphan_dir = queue.join("objects").join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&orphan_dir).unwrap();
    std::fs::write(orphan_dir.join(uuid::Uuid::new_v4().to_string()), b"x").unwrap();
    std::fs::write(queue.join("tmp").join("partial"), b"y").unwrap();
    let key = laravel::db::query!("SELECT object_key FROM chunks LIMIT 1")
        .scalar::<String>()
        .await
        .unwrap()
        .unwrap();
    std::fs::remove_file(queue.join("objects").join(&key)).unwrap();

    let report = app::transfers::cleanup::reconcile().await.unwrap();
    assert_eq!(report.temp_files_removed, 1);
    assert_eq!(report.orphan_objects_removed, 1);
    assert_eq!(report.missing_chunks, 1);
    assert_eq!(report.failed_transfers, 1);
    let view = show(&bob, t.transfer_id).await;
    assert_eq!(view.state, guide_contracts::TransferState::Failed);
    assert_eq!(view.reason.as_deref(), Some("CHUNK_LOST"));

    let audit = world.admin.get("/api/v1/admin/audit?limit=200").await;
    audit.expect(200);
    assert_eq!(audit.json()["chain"]["ok"], true);
    let text = audit.body.iter().map(|b| *b as char).collect::<String>();
    assert!(!text.contains(&alice.user_id), "actor references are masked");
}

/// P2P happy path: both online, DIRECT_READY, both hold direct permits, receipt closes it;
/// no chunk ever reaches the edge.
#[laravel::test(app = node)]
async fn direct_route_delivery_without_edge_chunks(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let ready = json!({"v": 1, "eventId": uuid::Uuid::new_v4(), "type": "presence.ready", "payload": {}});
    let mut bob_ws = ws_connect(&world.node, &bob).await;
    bob_ws.send(Message::Text(ready.to_string().into())).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let t = create(&alice, &bob, 4000).await;
    let sealed = seal(&t, &alice, &bob, &plain(4000));
    let id = t.transfer_id;
    let pinned: TransferView = serde_json::from_slice(
        &alice
            .client
            .put_json(&format!("/api/v1/transfers/{id}/envelope"), &sealed.envelope)
            .await
            .body,
    )
    .unwrap();
    assert_eq!(pinned.state, guide_contracts::TransferState::Negotiating);
    let direct = bob
        .client
        .post(
            &format!("/api/v1/transfers/{id}/route"),
            json!({"expectedVersion": pinned.version, "reason": "DIRECT_READY"}),
        )
        .await;
    direct.expect(200);
    assert_eq!(direct.json()["state"], "DIRECT");
    let version = direct.json()["version"].as_u64().unwrap();
    alice
        .client
        .post(
            &format!("/api/v1/transfers/{id}/lease"),
            json!({"kind": "direct", "expectedVersion": version}),
        )
        .await
        .expect(200);
    let permit = bob
        .client
        .post(
            &format!("/api/v1/transfers/{id}/lease"),
            json!({"kind": "direct", "expectedVersion": version}),
        )
        .await;
    permit.expect(200);
    // Renewal with the lease id keeps the same permit.
    let renewed = bob
        .client
        .post(
            &format!("/api/v1/transfers/{id}/lease"),
            json!({"kind": "direct", "expectedVersion": version, "leaseId": permit.json()["leaseId"]}),
        )
        .await;
    renewed.expect(200);
    assert_eq!(renewed.json()["leaseId"], permit.json()["leaseId"]);
    // The direct path never uploads to the edge.
    alice
        .client
        .send(
            "PUT",
            &format!("/api/v1/transfers/{id}/chunks/1"),
            &[],
            sealed.chunks[0].clone(),
        )
        .await
        .expect(409);

    let receipt = guide_crypto::sign_receipt(
        &bob.keys,
        ReceiptBody {
            kind: RECEIPT_KIND.into(),
            transfer_id: id,
            envelope_hash: sealed.envelope.envelope_hash.clone(),
            recipient_device_id: t.recipient_device_id,
            saved_at: "2026-12-16T12:00:00Z".into(),
            result: "saved".into(),
        },
    )
    .unwrap();
    let done = bob
        .client
        .send(
            "POST",
            &format!("/api/v1/transfers/{id}/receipt"),
            &[],
            serde_json::to_vec(&receipt).unwrap(),
        )
        .await;
    done.expect(200);
    let view = show(&alice, id).await;
    assert_eq!(view.state, guide_contracts::TransferState::Delivered);
    assert_eq!(view.route, guide_contracts::Route::P2p);
    let chunks = laravel::db::query!("SELECT COUNT(*) FROM chunks WHERE transfer_id = {id}")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(chunks, Some(0));
}

/// A receipt arriving after the download lease lapsed (TTL not reached) still closes the transfer.
#[laravel::test(app = node)]
async fn receipt_after_lapsed_lease_is_accepted(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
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
    app.travel(20.seconds());
    app::transfers::cleanup::run_once().await.unwrap();
    assert_eq!(show(&bob, id).await.state, guide_contracts::TransferState::Queued);
    let receipt = guide_crypto::sign_receipt(
        &bob.keys,
        ReceiptBody {
            kind: RECEIPT_KIND.into(),
            transfer_id: id,
            envelope_hash: sealed.envelope.envelope_hash.clone(),
            recipient_device_id: t.recipient_device_id,
            saved_at: "2026-12-16T12:00:00Z".into(),
            result: "saved".into(),
        },
    )
    .unwrap();
    let done = bob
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
    app.travel_back();
}

/// Sockets outlive the 10-minute access token (session still valid), plain HTTP does not.
#[laravel::test(app = node)]
async fn websocket_survives_token_expiry_but_http_does_not(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let mut ws = ws_connect(&world.node, &alice).await;
    app.travel(11.minutes());
    alice.client.get("/api/v1/me").await.expect(401);
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    let ping = json!({"v": 1, "eventId": uuid::Uuid::new_v4(), "type": "presence.ready", "payload": {}});
    ws.send(Message::Text(ping.to_string().into())).await.unwrap();
    let bogus = json!({"v": 1, "eventId": uuid::Uuid::new_v4(), "type": "nope", "payload": {}});
    ws.send(Message::Text(bogus.to_string().into())).await.unwrap();
    let event = next_of(&mut ws, "error").await;
    assert_eq!(event["payload"]["code"], "unknown_event");
    app.travel_back();
}

/// Framework-generated failures under /api/v1 still use the ApiError body.
#[laravel::test(app = node)]
async fn framework_errors_use_the_contract_body(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let id = uuid::Uuid::new_v4();
    for response in [
        world.admin.get("/api/v1/does-not-exist").await,
        alice.client.get(&format!("/api/v1/transfers/{id}/chunks/abc")).await,
        world.admin.get("/api/v1/admin/audit?limit=abc").await,
        alice
            .client
            .send(
                "PUT",
                &format!("/api/v1/transfers/{id}/chunks/1"),
                &[],
                vec![0u8; 3_000_000],
            )
            .await,
        alice.client.send("DELETE", "/api/v1/me", &[], vec![]).await,
    ] {
        assert!(response.status >= 400, "status {}", response.status);
        let body = response.json();
        assert!(
            body["code"].is_string() && body["requestId"].is_string(),
            "body: {}",
            String::from_utf8_lossy(&response.body)
        );
        let text = String::from_utf8_lossy(&response.body);
        assert!(
            !text.contains("src/") && !text.contains(".rs") && !text.contains("/Users"),
            "leak: {text}"
        );
    }
}

/// T12 concurrent quota: two senders race for the last node quota at the same moment; exactly
/// one reservation is accepted, the other gets 507 and stays PREPARING (no over-commit).
#[laravel::test(app = node)]
async fn concurrent_senders_get_the_last_quota_once(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let carol = world.member("carol").await;
    let bob = world.member("bob").await;
    let size = 40_000u64;
    let cipher = size as i64 + 16;
    world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": 1, "nodeQuotaBytes": cipher + cipher / 2}),
        )
        .await
        .expect(200);
    for round in 0..5 {
        let a = create(&alice, &bob, size).await;
        let c = create(&carol, &bob, size).await;
        let (sa, sc) = (
            seal(&a, &alice, &bob, &plain(size)),
            seal(&c, &carol, &bob, &plain(size)),
        );
        let (pa, pc) = (
            format!("/api/v1/transfers/{}/envelope", a.transfer_id),
            format!("/api/v1/transfers/{}/envelope", c.transfer_id),
        );
        let (ra, rc) = tokio::join!(
            alice.client.put_json(&pa, &sa.envelope),
            carol.client.put_json(&pc, &sc.envelope)
        );
        let mut statuses = [ra.status, rc.status];
        statuses.sort();
        assert_eq!(statuses, [200, 507], "round {round}: exactly one wins the last quota");
        let reserved =
            laravel::db::query!("SELECT COALESCE(SUM(bytes), 0) FROM reservations WHERE released_at IS NULL")
                .scalar::<i64>()
                .await
                .unwrap()
                .unwrap();
        assert!(
            reserved <= cipher + cipher / 2,
            "round {round}: {reserved} over the node quota"
        );
        let (winner, id) = if ra.status == 200 {
            (&alice, a.transfer_id)
        } else {
            (&carol, c.transfer_id)
        };
        let loser = if ra.status == 200 {
            (&carol, c.transfer_id)
        } else {
            (&alice, a.transfer_id)
        };
        assert_eq!(
            show(loser.0, loser.1).await.state,
            guide_contracts::TransferState::Preparing
        );
        let v = show(winner, id).await.version;
        winner
            .client
            .post(&format!("/api/v1/transfers/{id}/cancel"), json!({"expectedVersion": v}))
            .await;
        loser
            .0
            .client
            .post(
                &format!("/api/v1/transfers/{}/cancel", loser.1),
                json!({"expectedVersion": show(loser.0, loser.1).await.version}),
            )
            .await;
        app::transfers::cleanup::run_once().await.unwrap();
        let left = laravel::db::query!("SELECT COUNT(*) FROM reservations WHERE released_at IS NULL")
            .scalar::<i64>()
            .await
            .unwrap();
        assert_eq!(
            left,
            Some(0),
            "round {round}: cancel + cleanup releases the reservation"
        );
    }
}

/// T12 half write: the process dies while a chunk is being written (a partial temp file and no
/// chunk row). Start-up reconciliation removes the temp file, the transfer lists only the chunks
/// that were committed, and the sender re-sends the missing one to reach QUEUED.
#[laravel::test(app = node)]
async fn half_written_chunk_is_discarded_and_requested_again(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let size = guide_contracts::CHUNK_SIZE + 5_000;
    let t = create(&alice, &bob, size).await;
    let sealed = seal(&t, &alice, &bob, &plain(size));
    let id = t.transfer_id;
    let pinned: TransferView = serde_json::from_slice(
        &alice
            .client
            .put_json(&format!("/api/v1/transfers/{id}/envelope"), &sealed.envelope)
            .await
            .expect(200)
            .body,
    )
    .unwrap();
    alice
        .client
        .send(
            "PUT",
            &format!("/api/v1/transfers/{id}/chunks/1"),
            &[("content-type", "application/octet-stream")],
            sealed.chunks[0].clone(),
        )
        .await
        .expect(201);
    // Simulated kill -9 mid-write of chunk 2: half of its bytes in a temp file, no row, no object.
    let tmp = app::transfers::store::tmp_dir();
    std::fs::create_dir_all(&tmp).unwrap();
    let partial = tmp.join("killed-mid-write");
    std::fs::write(&partial, &sealed.chunks[1][..sealed.chunks[1].len() / 2]).unwrap();

    let report = app::transfers::cleanup::reconcile().await.unwrap();
    assert_eq!(report.temp_files_removed, 1);
    assert!(!partial.exists(), "partial chunk removed on start-up");
    let view = show(&alice, id).await;
    assert_eq!(
        view.stored_chunks,
        vec![1],
        "only the committed chunk counts; chunk 2 is requested again"
    );
    alice
        .client
        .post(
            &format!("/api/v1/transfers/{id}/commit"),
            json!({"expectedVersion": pinned.version}),
        )
        .await
        .expect(409);
    alice
        .client
        .send(
            "PUT",
            &format!("/api/v1/transfers/{id}/chunks/2"),
            &[("content-type", "application/octet-stream")],
            sealed.chunks[1].clone(),
        )
        .await
        .expect(201);
    let committed = alice
        .client
        .post(
            &format!("/api/v1/transfers/{id}/commit"),
            json!({"expectedVersion": pinned.version}),
        )
        .await;
    committed.expect(200);
    assert_eq!(
        serde_json::from_slice::<TransferView>(&committed.body).unwrap().state,
        guide_contracts::TransferState::Queued
    );
}

async fn lease(member: &Member, id: uuid::Uuid, body: Value) -> crate::support::Resp {
    member.client.post(&format!("/api/v1/transfers/{id}/lease"), body).await
}

async fn lease_expiry(lease: &str) -> i64 {
    laravel::db::query!("SELECT expires_at FROM leases WHERE id = {lease}")
        .scalar::<i64>()
        .await
        .unwrap()
        .unwrap()
}

/// A renewal repeats the grant's own checks: another kind, another version or a transfer that left
/// DOWNLOADING ends the permit instead of extending it.
#[laravel::test(app = node)]
async fn a_download_lease_is_renewed_only_as_what_it_is(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let t = create(&alice, &bob, 3000).await;
    let queued = upload(&alice, &t, &seal(&t, &alice, &bob, &plain(3000))).await;
    let id = t.transfer_id;
    let granted = lease(&bob, id, json!({"kind": "download", "expectedVersion": queued.version})).await;
    granted.expect(200);
    let granted = granted.json();
    let (permit, version) = (
        granted["leaseId"].as_str().unwrap().to_string(),
        granted["version"].as_u64().unwrap(),
    );
    let expiry = lease_expiry(&permit).await;
    app.travel(5.seconds());
    for (kind, expected) in [
        ("direct", version),
        ("direct", queued.version),
        ("download", queued.version),
        ("download", version + 1),
    ] {
        let refused = lease(
            &bob,
            id,
            json!({"kind": kind, "expectedVersion": expected, "leaseId": permit}),
        )
        .await;
        refused.expect(409);
        assert_eq!(refused.code(), "lease_lost", "{kind} {expected}");
        assert_eq!(lease_expiry(&permit).await, expiry);
    }
    // As v0.1.1 renews: same kind, the version of its last lease.
    for _ in 0..2 {
        let renewed = lease(
            &bob,
            id,
            json!({"kind": "download", "expectedVersion": version, "leaseId": permit}),
        )
        .await;
        renewed.expect(200);
        assert_eq!(renewed.json()["leaseId"], permit.as_str());
        assert_eq!(renewed.json()["version"], version);
    }
    let renewed = lease_expiry(&permit).await;
    assert!(renewed > expiry);
    // A state change that left the permit active (the case no path produces today).
    let row = id.to_string();
    laravel::db::query!("UPDATE transfers SET state = 'QUEUED', version = version + 1 WHERE id = {row}")
        .update()
        .await
        .unwrap();
    for expected in [version, version + 1] {
        lease(
            &bob,
            id,
            json!({"kind": "download", "expectedVersion": expected, "leaseId": permit}),
        )
        .await
        .expect(409);
    }
    assert_eq!(lease_expiry(&permit).await, renewed);
    app.travel_back();
}

/// A direct permit taken while NEGOTIATING survives the step to DIRECT, whether the client renews
/// with the version of its grant or with the newer one; it cannot turn into a download permit.
#[laravel::test(app = node)]
async fn a_direct_lease_survives_the_step_to_direct(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let ready = json!({"v": 1, "eventId": uuid::Uuid::new_v4(), "type": "presence.ready", "payload": {}});
    let mut bob_ws = ws_connect(&world.node, &bob).await;
    bob_ws.send(Message::Text(ready.to_string().into())).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let t = create(&alice, &bob, 4000).await;
    let sealed = seal(&t, &alice, &bob, &plain(4000));
    let id = t.transfer_id;
    let pinned = alice
        .client
        .put_json(&format!("/api/v1/transfers/{id}/envelope"), &sealed.envelope)
        .await
        .json();
    assert_eq!(pinned["state"], "NEGOTIATING");
    let version = pinned["version"].as_u64().unwrap();
    let granted = lease(&alice, id, json!({"kind": "direct", "expectedVersion": version})).await;
    granted.expect(200);
    let permit = granted.json()["leaseId"].clone();
    let renew = async |kind: &str, expected: u64| {
        lease(
            &alice,
            id,
            json!({"kind": kind, "expectedVersion": expected, "leaseId": permit}),
        )
        .await
    };
    renew("direct", version).await.expect(200);
    bob.client
        .post(
            &format!("/api/v1/transfers/{id}/route"),
            json!({"expectedVersion": version, "reason": "DIRECT_READY"}),
        )
        .await
        .expect(200);
    let renewed = renew("direct", version).await;
    renewed.expect(200);
    assert_eq!(renewed.json()["leaseId"], permit);
    assert_eq!(renewed.json()["version"], version + 1);
    renew("direct", version + 1).await.expect(200);
    renew("download", version + 1).await.expect(409);
    renew("direct", version - 1).await.expect(409);
}

/// A client that hangs up at any moment of a chunk upload leaves no file without a row, and the same
/// chunk sent twice at once keeps the one file its row names.
#[laravel::test(app = node)]
async fn a_dropped_upload_leaves_no_file_without_a_row(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let data = plain(1_048_576);
    let queue = app::transfers::store::objects_dir();
    let mut paths = Vec::new();
    for round in 0..12 {
        let t = create(&alice, &bob, data.len() as u64).await;
        let sealed = seal(&t, &alice, &bob, &data);
        alice
            .client
            .put_json(
                &format!("/api/v1/transfers/{}/envelope", t.transfer_id),
                &sealed.envelope,
            )
            .await
            .expect(200);
        let path = format!("/api/v1/transfers/{}/chunks/1", t.transfer_id);
        let (client, url, chunk) = (alice.client.clone(), path.clone(), sealed.chunks[0].clone());
        let upload = tokio::spawn(async move { client.send("PUT", &url, &[], chunk).await });
        let dir = if round % 2 == 0 {
            queue.join(t.transfer_id.to_string())
        } else {
            app::transfers::store::tmp_dir()
        };
        // Hang up as soon as the edge starts writing.
        while !upload.is_finished() && !std::fs::read_dir(&dir).is_ok_and(|mut d| d.next().is_some()) {
            tokio::task::yield_now().await;
        }
        upload.abort();
        paths.push((path, sealed.chunks[0].clone()));
    }
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let rows = async || {
        let mut keys = laravel::db::query!("SELECT object_key FROM chunks")
            .select_as::<String>()
            .await
            .unwrap();
        keys.sort();
        keys
    };
    let files = || {
        let mut keys = app::transfers::store::all_keys();
        keys.sort();
        keys
    };
    assert_eq!(files(), rows().await);

    let (path, chunk) = paths.pop().unwrap();
    laravel::db::query!("DELETE FROM chunks").delete().await.unwrap();
    let send = || alice.client.send("PUT", &path, &[], chunk.clone());
    let (a, b, c) = tokio::join!(send(), send(), send());
    for response in [a, b, c] {
        assert!([200, 201].contains(&response.status), "{}", response.status);
    }
    let kept = rows().await;
    assert_eq!(kept.len(), 1);
    assert!(
        app::transfers::store::exists(&kept[0]),
        "the recorded file is still there"
    );
}

/// An open transfer costs rows on every later pass: a user cannot hold any number of them.
#[laravel::test(app = node)]
async fn open_transfers_per_user_are_limited(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let t = create(&alice, &bob, 10).await;
    let (id, more) = (t.transfer_id.to_string(), app::transfers::MAX_OPEN_TRANSFERS - 1);
    laravel::db::query!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {more})
         INSERT INTO transfers (id, sender_user_id, sender_device_id, sender_key_version, recipient_user_id, recipient_device_id,
            recipient_key_version, size_bytes, chunk_count, state, route, version, created_at, expires_at, updated_at)
         SELECT 'fill-' || i, sender_user_id, sender_device_id, 1, recipient_user_id, recipient_device_id, 1, 1, 1, 'PREPARING',
            'NONE', 1, created_at, expires_at, updated_at FROM n JOIN transfers t WHERE t.id = {id}"
    )
    .insert()
    .await
    .unwrap();
    let body = json!({"recipientDeviceId": bob.device_id, "sizeBytes": 1, "recipientKeyVersion": 1});
    let refused = alice.client.post("/api/v1/transfers", body.clone()).await;
    refused.expect(429);
    assert_eq!(refused.code(), "too_many_open_transfers");
    // The limit is the sender's own, and closing one makes room.
    create(&bob, &alice, 10).await;
    laravel::db::query!("UPDATE transfers SET state = 'CANCELLED' WHERE id = 'fill-1'")
        .update()
        .await
        .unwrap();
    alice.client.post("/api/v1/transfers", body).await.expect(201);
}

/// `GET /transfers` closes only the caller's expired transfers; the worker sees to the others.
#[laravel::test(app = node)]
async fn the_list_expires_only_the_callers_transfers(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let carol = world.member("carol").await;
    let mine = create(&alice, &bob, 10).await;
    let other = create(&bob, &carol, 10).await;
    laravel::db::query!("UPDATE transfers SET expires_at = 1")
        .update()
        .await
        .unwrap();
    let list = alice.client.get("/api/v1/transfers").await;
    list.expect(200);
    assert_eq!(list.json()[0]["state"], "EXPIRED");
    let state = async |id: uuid::Uuid| {
        let id = id.to_string();
        laravel::db::query!("SELECT state FROM transfers WHERE id = {id}")
            .scalar::<String>()
            .await
            .unwrap()
            .unwrap()
    };
    assert_eq!(state(mine.transfer_id).await, "EXPIRED");
    assert_eq!(state(other.transfer_id).await, "PREPARING");
    app::transfers::cleanup::run_once().await.unwrap();
    assert_eq!(state(other.transfer_id).await, "EXPIRED");
}

/// The system clock jumps 40 days ahead while the node runs: nothing expires and nothing is
/// deleted, not even through a request. When the clock is right again, ordinary expiry goes on; a
/// node that was only switched off for 40 days cleans up at once.
#[laravel::test(app = node)]
async fn a_clock_jump_while_running_deletes_nothing(app: Application) {
    use app::transfers::{cleanup, clock};
    const DAY_MS: i64 = 86_400_000;
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let t = create(&alice, &bob, 3000).await;
    upload(&alice, &t, &seal(&t, &alice, &bob, &plain(3000))).await;
    let (_, direct) = crate::messaging::conversation(&alice, "DIRECT", &[&bob], None).await;
    let set = crate::messaging::devices(&alice, direct.conversation_id).await;
    let message = crate::messaging::seal(&alice, direct.conversation_id, set.version, &set, "bekleyen");
    crate::messaging::post(&alice, &message).await.expect(201);
    cleanup::run_once().await.unwrap();
    let left = async || {
        let bodies = laravel::db::query!("SELECT COUNT(body) FROM messages")
            .scalar::<i64>()
            .await
            .unwrap()
            .unwrap();
        (bodies, app::transfers::store::all_keys().len())
    };
    assert_eq!(left().await, (1, 1));

    clock::simulate(DAY_MS, 40 * DAY_MS);
    app.travel(40.days());
    assert!(clock::paused());
    let report = cleanup::run_once().await.unwrap();
    assert_eq!((report.expired, report.disposed, report.messages_purged), (0, 0, 0));
    assert_eq!(
        app::transfers::fresh(&t.transfer_id.to_string()).await.unwrap().state,
        "QUEUED"
    );
    assert_eq!(left().await, (1, 1));

    // Switched off for 40 days: the recorded time is old, the process is new.
    let seen = app::services::support::data_dir().join(clock::LAST_SEEN_FILE);
    let recorded = std::time::UNIX_EPOCH.elapsed().unwrap().as_millis() as i64;
    std::fs::write(&seen, (recorded - 40 * DAY_MS).to_string()).unwrap();
    clock::simulate(0, 0);
    assert!(!clock::paused());
    let report = cleanup::run_once().await.unwrap();
    assert_eq!((report.expired, report.disposed, report.messages_purged), (1, 1, 1));
    assert_eq!(left().await, (0, 0));

    // Started behind the recorded time: the clock is wrong, deleting waits.
    std::fs::write(&seen, (recorded + 40 * DAY_MS).to_string()).unwrap();
    clock::simulate(0, 0);
    assert!(clock::paused());
    std::fs::remove_file(&seen).unwrap();
    assert!(!clock::paused(), "removing the file is the way out, without a restart");
    app.travel_back();
}

/// `guide:cleanup` is a process of its own. It sees what `serve` recorded: with a clock that jumped
/// since, it expires nothing and says so, until the clock is right or the operator removes the file.
#[laravel::test(app = node)]
async fn a_manual_cleanup_respects_a_clock_jump(app: Application) {
    use app::transfers::{cleanup, clock};
    const DAY_MS: i64 = 86_400_000;
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let t = create(&alice, &bob, 3000).await;
    let id = t.transfer_id.to_string();
    upload(&alice, &t, &seal(&t, &alice, &bob, &plain(3000))).await;
    cleanup::run_once().await.unwrap();
    // The system clock cannot be moved here. A record 40 days older with the same boot clock is what
    // a jump of 40 days leaves behind, and content is due at the time it shows.
    laravel::db::query!("UPDATE transfers SET expires_at = 1 WHERE id = {id}")
        .update()
        .await
        .unwrap();
    let dir = app::services::support::data_dir();
    let seen = dir.join(clock::LAST_SEEN_FILE);
    let recorded = std::fs::read_to_string(&seen).unwrap();
    // Soon after the start of the machine a step counts as its time being set (a fresh CI runner).
    let since_boot: i64 = recorded.split_whitespace().nth(1).unwrap().parse().unwrap();
    if since_boot < 11 * 60_000 {
        eprintln!("skipped: the machine started less than 11 minutes ago");
        return;
    }
    let shifted: Vec<String> = recorded
        .split_whitespace()
        .enumerate()
        .map(|(n, part)| match n {
            0 => (part.parse::<i64>().unwrap() - 40 * DAY_MS).to_string(),
            _ => part.to_string(),
        })
        .collect();
    std::fs::write(&seen, shifted.join(" ")).unwrap();
    let run = || {
        crate::support::edge_command(&dir, &[], &["guide:cleanup"])
            .output()
            .unwrap()
    };
    let state = async || {
        laravel::db::query!("SELECT state FROM transfers WHERE id = {id}")
            .scalar::<String>()
            .await
            .unwrap()
            .unwrap()
    };
    let refused = run();
    assert_eq!(state().await, "QUEUED", "{refused:?}");
    assert_eq!(app::transfers::store::all_keys().len(), 1);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let said = [refused.stdout, refused.stderr].concat();
    assert!(String::from_utf8_lossy(&said).contains(clock::LAST_SEEN_FILE));
    assert_eq!(
        std::fs::read_to_string(&seen).unwrap(),
        shifted.join(" "),
        "not recorded"
    );

    std::fs::remove_file(&seen).unwrap();
    let allowed = run();
    assert!(allowed.status.success(), "{allowed:?}");
    assert_eq!(state().await, "EXPIRED");
    assert!(app::transfers::store::all_keys().is_empty());
}
