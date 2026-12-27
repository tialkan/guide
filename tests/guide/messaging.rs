//! ADR 0003 messaging, M01–M06, with real device keys and `seal_message`.

use futures_util::SinkExt;
use guide_contracts::{
    ConversationDevices, ConversationView, MessageHeader, MessagePage, MessagePlain, MessageView, PROTOCOL_VERSION,
    SealedMessage,
};
use guide_crypto::message::{RecipientKey, open_message, seal_message};
use laravel::testing::prelude::*;
use serde_json::json;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use crate::support::{Member, World};
use crate::transfers::{next_of, ws_connect};

fn node() -> Application {
    app::testing::node()
}

/// A second approved, logged-in device for an existing member.
async fn second_device(world: &World, member: &Member) -> Member {
    let (device_id, keys, identity, fingerprint) =
        world.enroll_with_fingerprint(&member.user_id, &member.username).await;
    world.approve_with(&device_id, &fingerprint).await;
    let client = world.node.client(Some(&identity)).login(&member.username).await;
    Member {
        user_id: member.user_id.clone(),
        username: member.username.clone(),
        device_id,
        keys,
        identity,
        client,
    }
}

pub(crate) async fn conversation(
    owner: &Member,
    kind: &str,
    others: &[&Member],
    title: Option<&str>,
) -> (u16, ConversationView) {
    let ids: Vec<&str> = others.iter().map(|m| m.user_id.as_str()).collect();
    let response = owner
        .client
        .post(
            "/api/v1/conversations",
            json!({"kind": kind, "memberUserIds": ids, "title": title}),
        )
        .await;
    assert!(
        response.status == 200 || response.status == 201,
        "create: {} {}",
        response.status,
        String::from_utf8_lossy(&response.body)
    );
    (response.status, serde_json::from_slice(&response.body).unwrap())
}

pub(crate) async fn devices(member: &Member, id: Uuid) -> ConversationDevices {
    let response = member.client.get(&format!("/api/v1/conversations/{id}/devices")).await;
    response.expect(200);
    serde_json::from_slice(&response.body).unwrap()
}

pub(crate) fn seal(
    sender: &Member,
    id: Uuid,
    version: u64,
    recipients: &ConversationDevices,
    text: &str,
) -> SealedMessage {
    let header = MessageHeader {
        protocol: PROTOCOL_VERSION,
        message_id: Uuid::new_v4(),
        conversation_id: id,
        conversation_version: version,
        sender_user_id: sender.user_id.parse().unwrap(),
        sender_device_id: sender.device_id.parse().unwrap(),
        sender_key_version: 1,
        sent_at: "2026-12-16T12:00:00Z".into(),
    };
    let keys: Vec<RecipientKey> = recipients
        .devices
        .iter()
        .map(|d| RecipientKey {
            device_id: d.device_id,
            key_version: d.key_version,
            wrap_public_key: d.wrap_public_key.clone(),
        })
        .collect();
    seal_message(
        header,
        &MessagePlain {
            text: text.into(),
            reply_to: None,
            transfer_ids: vec![],
        },
        &keys,
        &sender.keys,
    )
    .unwrap()
}

pub(crate) async fn post(sender: &Member, sealed: &SealedMessage) -> crate::support::Resp {
    let id = sealed.body.header.conversation_id;
    sender
        .client
        .send(
            "POST",
            &format!("/api/v1/conversations/{id}/messages"),
            &[("content-type", "application/json")],
            serde_json::to_vec(sealed).unwrap(),
        )
        .await
}

async fn pending(member: &Member) -> Vec<MessageView> {
    let response = member.client.get("/api/v1/messages/pending").await;
    response.expect(200);
    serde_json::from_slice(&response.body).unwrap()
}

fn open(view: &MessageView, sender: &Member, reader: &Member) -> String {
    open_message(
        &view.sealed,
        &sender.keys.sign_public_b64(),
        &reader.keys,
        reader.device_id.parse().unwrap(),
    )
    .unwrap()
    .text
}

async fn ack(member: &Member, ids: &[Uuid]) {
    member
        .client
        .post("/api/v1/messages/ack", json!({"messageIds": ids}))
        .await
        .expect(204);
}

/// M01: personal message, delivered online (WS hint) and offline (pending after login); DIRECT is unique.
#[laravel::test(app = node)]
async fn m01_direct_message_online_and_offline(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let (status, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    assert_eq!(status, 201);
    let (again, same) = conversation(&bob, "DIRECT", &[&alice], None).await;
    assert_eq!(
        (again, same.conversation_id),
        (200, direct.conversation_id),
        "DIRECT is unique per pair"
    );

    // Online: bob's socket gets a content-free hint, then reads and acknowledges.
    let mut bob_ws = ws_connect(&world.node, &bob).await;
    let ready = json!({"v": 1, "eventId": Uuid::new_v4(), "type": "presence.ready", "payload": {}});
    bob_ws.send(Message::Text(ready.to_string().into())).await.unwrap();
    let mut alice_ws = ws_connect(&world.node, &alice).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let set = devices(&alice, direct.conversation_id).await;
    assert_eq!(set.devices.len(), 2, "both members' devices, sender included");
    let first = seal(
        &alice,
        direct.conversation_id,
        set.version,
        &set,
        "Merhaba Bob — çevrimiçi",
    );
    let stored = post(&alice, &first).await;
    stored.expect(201);
    let hint = next_of(&mut bob_ws, "message.new").await;
    assert_eq!(hint["payload"]["messageId"], first.body.header.message_id.to_string());
    assert!(
        hint["payload"].get("sealed").is_none() && hint["payload"].get("text").is_none(),
        "hints carry no content"
    );
    // Same id + same body is idempotent; a different body under that id is refused.
    post(&alice, &first).await.expect(200);
    let recipients: Vec<RecipientKey> = set
        .devices
        .iter()
        .map(|d| RecipientKey {
            device_id: d.device_id,
            key_version: d.key_version,
            wrap_public_key: d.wrap_public_key.clone(),
        })
        .collect();
    let other = MessagePlain {
        text: "başka".into(),
        reply_to: None,
        transfer_ids: vec![],
    };
    let forged = seal_message(first.body.header.clone(), &other, &recipients, &alice.keys).unwrap();
    post(&alice, &forged).await.expect(409);

    let inbox = pending(&bob).await;
    assert_eq!(inbox.len(), 1);
    assert_eq!(open(&inbox[0], &alice, &bob), "Merhaba Bob — çevrimiçi");
    ack(&bob, &[first.body.header.message_id]).await;
    ack(&bob, &[first.body.header.message_id]).await;
    let delivered = next_of(&mut alice_ws, "message.delivered").await;
    assert_eq!(
        delivered["payload"]["messageId"],
        first.body.header.message_id.to_string()
    );
    assert!(pending(&bob).await.is_empty());

    // Offline: bob's socket is gone; the message waits for his device.
    drop(bob_ws);
    let second = seal(
        &alice,
        direct.conversation_id,
        set.version,
        &set,
        "Çevrimdışıyken gelen",
    );
    post(&alice, &second).await.expect(201);
    let bob_again = world.node.client(Some(&bob.identity)).login("bob").await;
    let inbox: Vec<MessageView> =
        serde_json::from_slice(&bob_again.get("/api/v1/messages/pending").await.body).unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(open(&inbox[0], &alice, &bob), "Çevrimdışıyken gelen");
    let page: MessagePage = serde_json::from_slice(
        &bob.client
            .get(&format!(
                "/api/v1/conversations/{}/messages?limit=1",
                direct.conversation_id
            ))
            .await
            .body,
    )
    .unwrap();
    assert_eq!(page.messages.len(), 1);
    let cursor = page.next_cursor.expect("second page");
    let rest: MessagePage = serde_json::from_slice(
        &bob.client
            .get(&format!(
                "/api/v1/conversations/{}/messages?after={cursor}",
                direct.conversation_id
            ))
            .await
            .body,
    )
    .unwrap();
    assert_eq!(rest.messages.len(), 1);
    assert_eq!(rest.messages[0].message_id, second.body.header.message_id);

    // DIRECT has no membership changes.
    let patch = alice
        .client
        .patch(
            &format!("/api/v1/conversations/{}/members", direct.conversation_id),
            json!({"expectedVersion": 1, "addUserIds": []}),
        )
        .await;
    patch.expect(409);
}

/// M02: a group of 3 members with 4 devices; every device opens the message, the edge
/// counts deliveries per device.
#[laravel::test(app = node)]
async fn m02_group_three_members_four_devices(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let carol = world.member("carol").await;
    let carol_phone = second_device(&world, &carol).await;
    let (_, group) = conversation(&alice, "GROUP", &[&bob, &carol], Some("Proje ekibi")).await;
    assert_eq!(group.members.len(), 3);
    assert_eq!(group.title.as_deref(), Some("Proje ekibi"));
    let set = devices(&bob, group.conversation_id).await;
    assert_eq!(set.devices.len(), 4);
    let sealed = seal(&alice, group.conversation_id, set.version, &set, "Toplantı 14:00");
    let view: MessageView = serde_json::from_slice(&post(&alice, &sealed).await.expect(201).body).unwrap();
    assert_eq!(
        (view.recipient_devices, view.delivered_devices),
        (4, 1),
        "sender's own device counts as delivered"
    );
    for reader in [&bob, &carol, &carol_phone] {
        let inbox = pending(reader).await;
        assert_eq!(inbox.len(), 1);
        assert_eq!(open(&inbox[0], &alice, reader), "Toplantı 14:00");
        ack(reader, &[sealed.body.header.message_id]).await;
    }
    let list: Vec<ConversationView> =
        serde_json::from_slice(&carol.client.get("/api/v1/conversations").await.body).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].unread, 0);

    // Only the owner changes membership, and only against the current version.
    bob.client
        .patch(
            &format!("/api/v1/conversations/{}/members", group.conversation_id),
            json!({"expectedVersion": 1, "removeUserIds": [carol.user_id]}),
        )
        .await
        .expect(403);
    alice
        .client
        .patch(
            &format!("/api/v1/conversations/{}/members", group.conversation_id),
            json!({"expectedVersion": 7, "title": "x"}),
        )
        .await
        .expect(409);
    let long = "a".repeat(81);
    alice
        .client
        .patch(
            &format!("/api/v1/conversations/{}/members", group.conversation_id),
            json!({"expectedVersion": 1, "title": long}),
        )
        .await
        .expect(400);
    // The owner leaving hands ownership to the oldest remaining member.
    alice
        .client
        .post(
            &format!("/api/v1/conversations/{}/leave", group.conversation_id),
            json!({}),
        )
        .await
        .expect(204);
    let after: ConversationView = serde_json::from_slice(
        &bob.client
            .get(&format!("/api/v1/conversations/{}", group.conversation_id))
            .await
            .body,
    )
    .unwrap();
    assert_eq!(after.members.len(), 2);
    assert!(
        after
            .members
            .iter()
            .any(|m| m.role == guide_contracts::MemberRole::Owner)
    );
    alice
        .client
        .get(&format!("/api/v1/conversations/{}", group.conversation_id))
        .await
        .expect(404);
}

/// M03: after removal (and after a device is revoked or a user locked) new messages are not
/// wrapped to them: sealing to the old set is refused, the removed member reads nothing new.
#[laravel::test(app = node)]
async fn m03_removed_member_is_not_wrapped(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let carol = world.member("carol").await;
    let dave = world.member("dave").await;
    let (_, group) = conversation(&alice, "GROUP", &[&bob, &carol, &dave], Some("Ekip")).await;
    let old = devices(&alice, group.conversation_id).await;
    let mut carol_ws = ws_connect(&world.node, &carol).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let changed = alice
        .client
        .patch(
            &format!("/api/v1/conversations/{}/members", group.conversation_id),
            json!({"expectedVersion": old.version, "removeUserIds": [carol.user_id]}),
        )
        .await;
    changed.expect(200);
    let hint = next_of(&mut carol_ws, "conversation.changed").await;
    assert_eq!(hint["payload"]["conversationId"], group.conversation_id.to_string());
    let audit = laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE type = 'conversation.members.changed'")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(audit, Some(1));

    // Stale version and the old device set are both refused.
    let stale = post(&alice, &seal(&alice, group.conversation_id, old.version, &old, "eski")).await;
    stale.expect(409);
    assert_eq!(stale.code(), "conversation_version");
    let new = devices(&alice, group.conversation_id).await;
    assert_eq!(new.devices.len(), 3);
    let wrong_set = post(
        &alice,
        &seal(&alice, group.conversation_id, new.version, &old, "eski küme"),
    )
    .await;
    wrong_set.expect(409);
    assert_eq!(wrong_set.code(), "recipients_mismatch");
    let sealed = seal(&alice, group.conversation_id, new.version, &new, "Carol'sız");
    post(&alice, &sealed).await.expect(201);
    assert!(
        sealed
            .body
            .recipients
            .iter()
            .all(|r| r.device_id.to_string() != carol.device_id)
    );
    assert!(pending(&carol).await.is_empty());
    carol
        .client
        .get(&format!("/api/v1/conversations/{}/messages", group.conversation_id))
        .await
        .expect(404);

    // A revoked device and a locked user leave the set too.
    world
        .admin
        .patch(
            &format!("/api/v1/admin/devices/{}", dave.device_id),
            json!({"action": "revoke"}),
        )
        .await
        .expect(200);
    world
        .admin
        .patch(
            &format!("/api/v1/admin/users/{}", bob.user_id),
            json!({"status": "LOCKED"}),
        )
        .await
        .expect(200);
    let left = devices(&alice, group.conversation_id).await;
    assert_eq!(left.devices.len(), 1, "only alice's own device remains");
    // Their undelivered copies no longer block the "all acknowledged" purge.
    app::transfers::cleanup::run_once().await.unwrap();
    let message_id = sealed.body.header.message_id.to_string();
    let body = laravel::db::query!("SELECT body FROM messages WHERE id = {message_id}")
        .scalar::<Option<String>>()
        .await
        .unwrap()
        .flatten();
    assert!(body.is_none());
}

/// M04: bad signature, bad hash, foreign sender device, recipient-set mismatch, oversize.
#[laravel::test(app = node)]
async fn m04_integrity_and_sender_checks(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let mallory = world.member("mallory").await;
    let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    let set = devices(&alice, direct.conversation_id).await;

    let mut bad_sig = seal(&alice, direct.conversation_id, set.version, &set, "imza");
    bad_sig.signature = seal(&alice, direct.conversation_id, set.version, &set, "başka").signature;
    let r = post(&alice, &bad_sig).await;
    r.expect(422);
    assert_eq!(r.code(), "message_invalid");

    let mut bad_hash = seal(&alice, direct.conversation_id, set.version, &set, "özet");
    bad_hash.body.nonce = seal(&alice, direct.conversation_id, set.version, &set, "x").body.nonce;
    post(&alice, &bad_hash).await.expect(422);

    // Signed by bob's keys but claiming alice's device: the session device decides.
    let mut as_bob = seal(&bob, direct.conversation_id, set.version, &set, "taklit");
    as_bob.body.header.sender_device_id = alice.device_id.parse().unwrap();
    post(&bob, &as_bob).await.expect(403);
    // Alice's header sent through bob's session.
    post(&bob, &seal(&alice, direct.conversation_id, set.version, &set, "x"))
        .await
        .expect(403);

    // Missing recipient (bob) and an extra device (mallory) are both mismatches.
    let mut only_me = set.clone();
    only_me.devices.retain(|d| d.device_id.to_string() == alice.device_id);
    post(
        &alice,
        &seal(&alice, direct.conversation_id, set.version, &only_me, "eksik"),
    )
    .await
    .expect(409);
    let mut extra = set.clone();
    let mallory_entry: guide_contracts::DirectoryEntry = serde_json::from_slice(
        &alice
            .client
            .get(&format!("/api/v1/devices/{}/keys/1", mallory.device_id))
            .await
            .body,
    )
    .unwrap();
    extra.devices.push(mallory_entry);
    post(
        &alice,
        &seal(&alice, direct.conversation_id, set.version, &extra, "fazla"),
    )
    .await
    .expect(409);

    // A non-member cannot post or read, and learns nothing (404).
    post(
        &mallory,
        &seal(&mallory, direct.conversation_id, set.version, &set, "dışarıdan"),
    )
    .await
    .expect(404);

    // Oversize body.
    let huge = vec![b' '; guide_contracts::MAX_SEALED_MESSAGE_BYTES + 1];
    alice
        .client
        .send(
            "POST",
            &format!("/api/v1/conversations/{}/messages", direct.conversation_id),
            &[],
            huge,
        )
        .await
        .expect(413);
    let stored = laravel::db::query!("SELECT COUNT(*) FROM messages")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(stored, Some(0));
}

/// M05: ciphertext is purged once every device acknowledged it, or when the TTL passes; a
/// disposal record and an audit event are written; expired messages are unreadable at once.
#[laravel::test(app = node)]
async fn m05_purge_after_full_ack_and_ttl(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    let set = devices(&alice, direct.conversation_id).await;
    let acked = seal(&alice, direct.conversation_id, set.version, &set, "okundu");
    post(&alice, &acked).await.expect(201);
    let unread = seal(&alice, direct.conversation_id, set.version, &set, "okunmadı");
    post(&alice, &unread).await.expect(201);
    ack(&bob, &[acked.body.header.message_id]).await;
    let report = app::transfers::cleanup::run_once().await.unwrap();
    assert_eq!(report.messages_purged, 1);
    let body_of = async |id: Uuid| {
        let id = id.to_string();
        laravel::db::query!("SELECT body FROM messages WHERE id = {id}")
            .scalar::<Option<String>>()
            .await
            .unwrap()
            .flatten()
    };
    assert!(body_of(acked.body.header.message_id).await.is_none());
    assert!(body_of(unread.body.header.message_id).await.is_some());

    // TTL: settings bound 1..365 days; default 30 days.
    let settings = world.admin.get("/api/v1/admin/settings").await.json();
    assert_eq!(settings["messageTtlSecs"], 30 * 24 * 3600);
    let version = settings["version"].as_i64().unwrap();
    world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": version, "messageTtlSecs": 3600}),
        )
        .await
        .expect(400);
    world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": version, "messageTtlSecs": 86400}),
        )
        .await
        .expect(200);
    app.travel(31.days());
    let bob_later = world.node.client(Some(&bob.identity)).login("bob").await;
    let inbox: Vec<MessageView> =
        serde_json::from_slice(&bob_later.get("/api/v1/messages/pending").await.expect(200).body).unwrap();
    assert!(
        inbox.is_empty(),
        "expired messages are unreadable before the worker runs"
    );
    let report = app::transfers::cleanup::run_once().await.unwrap();
    assert_eq!(report.messages_purged, 1);
    assert!(body_of(unread.body.header.message_id).await.is_none());
    app.travel_back();
    let records = laravel::db::query!(
        "SELECT COUNT(*) FROM disposal_records WHERE subject_kind = 'message' AND physical_verified = 1"
    )
    .scalar::<i64>()
    .await
    .unwrap();
    assert_eq!(records, Some(2));
    let purged = laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE type = 'message.purged'")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(purged, Some(2));
    let report = app::services::audit::verify(None).await.unwrap();
    assert!(report.ok(), "{:?}", report.problems);
}

/// M06: an administrator cannot read message content; attempts are audited; audit events and
/// the dashboard carry no content or titles.
#[laravel::test(app = node)]
async fn m06_admin_cannot_read_content(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let (_, group) = conversation(&alice, "GROUP", &[&bob], Some("Gizli-Başlık-XYZ")).await;
    let set = devices(&alice, group.conversation_id).await;
    let sealed = seal(&alice, group.conversation_id, set.version, &set, "İçerik-ABC");
    post(&alice, &sealed).await.expect(201);

    let id = group.conversation_id;
    world
        .admin
        .get(&format!("/api/v1/conversations/{id}"))
        .await
        .expect(403);
    world
        .admin
        .get(&format!("/api/v1/conversations/{id}/messages"))
        .await
        .expect(403);
    world.admin.get("/api/v1/messages/pending").await.expect(403);
    // An administrator who is also a USER with a device, but not a member: 404 and audited.
    let admin_id = world.admin.get("/api/v1/me").await.json()["userId"]
        .as_str()
        .unwrap()
        .to_string();
    let (device_id, keys, identity, fingerprint) = world.enroll_with_fingerprint(&admin_id, "admin").await;
    world.approve_with(&device_id, &fingerprint).await;
    let admin_device = world.node.client(Some(&identity)).login("admin").await;
    admin_device
        .get(&format!("/api/v1/conversations/{id}/messages"))
        .await
        .expect(404);
    admin_device
        .get(&format!("/api/v1/conversations/{id}"))
        .await
        .expect(404);
    let _ = keys;
    let probes = laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE type = 'admin.content.denied'")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(probes, Some(2));

    let events = laravel::db::query!("SELECT event FROM audit_events")
        .select_as::<String>()
        .await
        .unwrap()
        .join("\n");
    assert!(
        !events.contains("Gizli-Başlık-XYZ")
            && !events.contains("İçerik-ABC")
            && !events.contains(&sealed.body.ciphertext)
    );
    assert!(events.contains("conversation.created") && events.contains("message.stored"));
    let audit_view = world.admin.get("/api/v1/admin/audit").await;
    audit_view.expect(200);
    let dashboard = world.admin.get("/api/v1/admin/dashboard").await;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&audit_view.body),
        String::from_utf8_lossy(&dashboard.body)
    );
    assert!(!text.contains("Gizli-Başlık-XYZ") && !text.contains(&sealed.body.ciphertext));
}

/// Stored bodies count against the sender's own quota, which has its own 507 code. An acknowledged
/// message gives its bytes back, and a repeat of a stored message is answered whatever the quota.
#[laravel::test(app = node)]
async fn the_message_quota_is_507_and_an_ack_releases_it(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    let set = devices(&alice, direct.conversation_id).await;
    let write = |text: &str| seal(&alice, direct.conversation_id, set.version, &set, text);
    let first = write("bir");
    post(&alice, &first).await.expect(201);
    // As if the waiting messages were that large.
    let full = app::services::messaging::MESSAGE_QUOTA_BYTES;
    laravel::db::query!("UPDATE messages SET size_bytes = {full}")
        .update()
        .await
        .unwrap();
    let second = write("iki");
    let refused = post(&alice, &second).await;
    refused.expect(507);
    assert_eq!(refused.code(), "message_quota_exceeded");
    post(&alice, &first).await.expect(200);
    post(&bob, &seal(&bob, direct.conversation_id, set.version, &set, "bob"))
        .await
        .expect(201);

    ack(&bob, &[first.body.header.message_id]).await;
    app::transfers::cleanup::run_once().await.unwrap();
    post(&alice, &second).await.expect(201);
}

/// Messages keep the same free disk floor as files, after everything the queue has promised.
#[laravel::test]
async fn messages_respect_the_free_disk_floor() {
    let app = app::testing::node_with(&app::testing::fresh_dir(), &[("GUIDE_MIN_FREE_PERCENT", "1")]);
    app.scope(async || {
        let world = World::new(&app).await;
        let (alice, bob) = (world.member("alice").await, world.member("bob").await);
        let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
        let set = devices(&alice, direct.conversation_id).await;
        let t = crate::transfers::create(&alice, &bob, 10).await;
        // More than any disk holds.
        let (id, bytes) = (t.transfer_id.to_string(), i64::MAX / 4);
        laravel::db::query!(
            "INSERT INTO reservations (transfer_id, user_id, bytes, created_at) VALUES ({id}, {alice.user_id}, {bytes}, 1)"
        )
        .insert()
        .await
        .unwrap();
        let refused = post(&alice, &seal(&alice, direct.conversation_id, set.version, &set, "a")).await;
        refused.expect(507);
        assert_eq!(refused.code(), "insufficient_storage");
    })
    .await;
}

/// One device cannot post without end; a repeat of a stored message costs nothing.
#[laravel::test(app = node)]
async fn posting_is_limited_per_device_and_minute(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    let set = devices(&alice, direct.conversation_id).await;
    let first = seal(&alice, direct.conversation_id, set.version, &set, "ilk");
    let started = std::time::Instant::now();
    post(&alice, &first).await.expect(201);
    let stale = seal(&alice, direct.conversation_id, set.version + 1, &set, "eski sürüm");
    for _ in 1..app::services::messaging::MESSAGES_PER_MINUTE {
        post(&alice, &stale).await.expect(409);
    }
    let refused = post(
        &alice,
        &seal(&alice, direct.conversation_id, set.version, &set, "fazla"),
    )
    .await;
    // A machine too busy for this many requests in a minute proves nothing here; the counting itself
    // is tested without a clock in `services::messaging`.
    if started.elapsed() >= std::time::Duration::from_secs(60) {
        return;
    }
    refused.expect(429);
    assert_eq!(refused.code(), "rate_limited");
    post(&alice, &first).await.expect(200);
    post(&bob, &seal(&bob, direct.conversation_id, set.version, &set, "bob"))
        .await
        .expect(201);
}

/// The member list is bounded and the owner checked before a single id is looked up.
#[laravel::test(app = node)]
async fn member_changes_are_bounded_and_owner_first(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let carol = world.member("carol").await;
    let (_, group) = conversation(&alice, "GROUP", &[&bob], Some("grup")).await;
    let path = format!("/api/v1/conversations/{}/members", group.conversation_id);
    let change = |add: Vec<String>| json!({"expectedVersion": group.version, "addUserIds": add, "removeUserIds": []});
    let strangers: Vec<String> = (0..65).map(|_| Uuid::new_v4().to_string()).collect();
    let long = alice.client.patch(&path, change(strangers.clone())).await;
    long.expect(400);
    assert_eq!(long.code(), "invalid_members");
    // An unknown id would answer 404: the member who is not the owner never gets that far.
    let other = bob.client.patch(&path, change(strangers[..1].to_vec())).await;
    other.expect(403);
    assert_eq!(other.code(), "owner_required");
    let twice = vec![carol.user_id.clone(); 65];
    alice.client.patch(&path, change(twice)).await.expect(200);
}

/// `after` pages through the waiting messages without acknowledging any; without it the answer is
/// the one older clients know. A record that cannot be decoded neither blocks nor ends the queue.
#[laravel::test(app = node)]
async fn pending_pages_with_an_optional_cursor(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    let set = devices(&alice, direct.conversation_id).await;
    let mut ids = Vec::new();
    for n in 0..60 {
        let message = seal(&alice, direct.conversation_id, set.version, &set, &format!("ileti {n}"));
        post(&alice, &message).await.expect(201);
        ids.push(message.body.header.message_id);
        // Distinct times, so the order of arrival is the order of the ids above.
        let (id, at) = (ids[n].to_string(), 1_000 + n as i64);
        laravel::db::query!("UPDATE messages SET received_at = {at} WHERE id = {id}")
            .update()
            .await
            .unwrap();
    }
    // The first 55 are unreadable: more than one internal step.
    laravel::db::query!("UPDATE messages SET body = '{{}}' WHERE received_at < 1055")
        .update()
        .await
        .unwrap();
    let get = async |query: &str| -> Vec<Uuid> {
        let response = bob.client.get(&format!("/api/v1/messages/pending{query}")).await;
        response.expect(200);
        let views: Vec<MessageView> = serde_json::from_slice(&response.body).unwrap();
        views.iter().map(|v| v.message_id).collect()
    };
    assert_eq!(get("").await, ids[55..]);
    assert_eq!(
        get("?after=0_00000000-0000-0000-0000-000000000000").await,
        ids[55..],
        "unreadable records are not the end"
    );
    assert_eq!(get(&format!("?after=1057_{}", ids[57])).await, ids[58..]);
    assert!(get(&format!("?after=1059_{}", ids[59])).await.is_empty());
    bob.client.get("/api/v1/messages/pending?after=x").await.expect(400);

    // Large bodies are cut by size, never to nothing.
    let limit = app::services::messaging::PENDING_BYTES;
    let big = seal(&alice, direct.conversation_id, set.version, &set, "büyük");
    let mut text = serde_json::to_string(&big).unwrap();
    text.push_str(&" ".repeat(250_000));
    laravel::db::query!("UPDATE messages SET body = {text}")
        .update()
        .await
        .unwrap();
    let page = get("?after=0_00000000-0000-0000-0000-000000000000").await;
    assert_eq!(page.len(), limit / text.len());
    assert_eq!(get("").await.len(), 60);

    let delivered = laravel::db::query!(
        "SELECT COUNT(*) FROM message_deliveries WHERE device_id = {bob.device_id} AND acked_at IS NOT NULL"
    )
    .scalar::<i64>()
    .await
    .unwrap();
    assert_eq!(delivered, Some(0), "reading the queue delivers nothing");
}

/// Nobody could read a message whose other members have no active device: it is refused instead of
/// counting as delivered to the sender's own device.
#[laravel::test(app = node)]
async fn a_message_nobody_else_could_receive_is_refused(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob, carol) = (
        world.member("alice").await,
        world.member("bob").await,
        world.member("carol").await,
    );
    let _second = second_device(&world, &alice).await;
    let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    let (_, group) = conversation(&alice, "GROUP", &[&bob, &carol], Some("Ekip")).await;
    let send = async |id: Uuid| {
        let set = devices(&alice, id).await;
        let sealed = seal(&alice, id, set.version, &set, "merhaba");
        let response = post(&alice, &sealed).await;
        (response.status, response.code(), sealed)
    };
    let (status, _, before) = send(direct.conversation_id).await;
    assert_eq!(status, 201);
    let revoke = async |member: &Member| {
        world
            .admin
            .patch(
                &format!("/api/v1/admin/devices/{}", member.device_id),
                json!({"action": "revoke"}),
            )
            .await
            .expect(200);
    };

    revoke(&bob).await;
    let (status, code, _) = send(direct.conversation_id).await;
    assert_eq!((status, code.as_str()), (409, "recipient_without_device"));
    // Carol still reads the group.
    assert_eq!(send(group.conversation_id).await.0, 201);
    revoke(&carol).await;
    let (status, code, _) = send(group.conversation_id).await;
    assert_eq!((status, code.as_str()), (409, "recipient_without_device"));
    let stored = laravel::db::query!("SELECT COUNT(*) FROM messages")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(stored, Some(2));
    // A repeat of a message stored earlier still gets its answer.
    post(&alice, &before).await.expect(200);
}
