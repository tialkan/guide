//! ADR 0003 ek: read receipts. Membership is checked as strictly as delivery, the organisation
//! policy and each user's preference gate both sending and seeing, and read rows follow the
//! message TTL.

use futures_util::StreamExt;
use guide_contracts::{ConversationReceipts, ConversationView, MessageReceipt, SealedMessage};
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::messaging::{conversation, devices, post, seal};
use crate::support::{Member, World};
use crate::transfers::{next_of, ws_connect};

fn node() -> Application {
    app::testing::node()
}

async fn send(sender: &Member, conv: &ConversationView, text: &str) -> SealedMessage {
    let set = devices(sender, conv.conversation_id).await;
    let sealed = seal(sender, conv.conversation_id, set.version, &set, text);
    post(sender, &sealed).await.expect(201);
    sealed
}

fn id_of(m: &SealedMessage) -> Uuid {
    m.body.header.message_id
}

async fn read(member: &Member, conv: Uuid, up_to: Uuid) -> u16 {
    member
        .client
        .post(
            "/api/v1/messages/read",
            json!({"conversationId": conv, "upToMessageId": up_to}),
        )
        .await
        .status
}

async fn receipts(member: &Member, conv: Uuid) -> ConversationReceipts {
    let response = member
        .client
        .get(&format!("/api/v1/conversations/{conv}/receipts"))
        .await;
    response.expect(200);
    serde_json::from_slice(&response.body).unwrap()
}

fn receipt(all: &ConversationReceipts, id: Uuid) -> MessageReceipt {
    all.receipts
        .iter()
        .find(|r| r.message_id == id)
        .cloned()
        .expect("receipt")
}

async fn reads_count() -> i64 {
    laravel::db::query!("SELECT COUNT(*) FROM message_reads")
        .scalar::<i64>()
        .await
        .unwrap()
        .unwrap_or(0)
}

async fn set_preference(member: &Member, on: bool) -> Value {
    member
        .client
        .patch("/api/v1/me/preferences", json!({"readReceipts": on}))
        .await
        .expect(200)
        .json()
}

async fn set_policy(world: &World, on: bool) {
    let settings = world.admin.get("/api/v1/admin/settings").await.json();
    world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": settings["version"], "readReceiptsEnabled": on}),
        )
        .await
        .expect(200);
}

/// A member reports a read; the sender gets a content-free `message.read` hint and sees the
/// read count, also after the ciphertext was purged on full delivery.
#[laravel::test(app = node)]
async fn member_reads_and_sender_sees_it(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    let first = send(&alice, &direct, "bir").await;
    let second = send(&alice, &direct, "iki").await;
    bob.client
        .post(
            "/api/v1/messages/ack",
            json!({"messageIds": [id_of(&first), id_of(&second)]}),
        )
        .await
        .expect(204);
    let report = app::transfers::cleanup::run_once().await.unwrap();
    assert_eq!(report.messages_purged, 2, "ciphertext goes on full delivery");

    let before = receipts(&alice, direct.conversation_id).await;
    assert!(before.reads_visible);
    assert_eq!(receipt(&before, id_of(&first)).read_users, 0);
    assert_eq!(receipt(&before, id_of(&first)).delivered_devices, 2);

    let mut alice_ws = ws_connect(&world.node, &alice).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(read(&bob, direct.conversation_id, id_of(&second)).await, 204);
    let hint = next_of(&mut alice_ws, "message.read").await;
    assert_eq!(hint["payload"], json!({"conversationId": direct.conversation_id}));

    let after = receipts(&alice, direct.conversation_id).await;
    for m in [&first, &second] {
        let r = receipt(&after, id_of(m));
        assert_eq!((r.read_users, r.recipient_users), (1, 1), "read by everyone");
    }
    // Idempotent; the reader's own receipts list holds only its own messages.
    assert_eq!(read(&bob, direct.conversation_id, id_of(&second)).await, 204);
    assert_eq!(reads_count().await, 2);
    assert!(receipts(&bob, direct.conversation_id).await.receipts.is_empty());
    // The edge stamps its own time; client fields are refused.
    let extra = bob
        .client
        .post(
            "/api/v1/messages/read",
            json!({"conversationId": direct.conversation_id, "upToMessageId": id_of(&second), "readAt": "2020-01-01T00:00:00Z"}),
        )
        .await;
    assert_eq!(extra.status, 400);
}

/// Someone outside the conversation can neither report nor see reads; an unknown or foreign
/// anchor message is refused the same way.
#[laravel::test(app = node)]
async fn non_member_is_refused(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let mallory = world.member("mallory").await;
    let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    let message = send(&alice, &direct, "özel").await;
    assert_eq!(read(&mallory, direct.conversation_id, id_of(&message)).await, 404);
    mallory
        .client
        .get(&format!("/api/v1/conversations/{}/receipts", direct.conversation_id))
        .await
        .expect(404);
    // A message from another conversation as anchor.
    let (_, other) = conversation(&mallory, "DIRECT", &[&alice], None).await;
    let foreign = send(&mallory, &other, "başka").await;
    assert_eq!(read(&bob, direct.conversation_id, id_of(&foreign)).await, 404);
    assert_eq!(read(&bob, direct.conversation_id, Uuid::new_v4()).await, 404);
    assert_eq!(reads_count().await, 0);
}

/// A member removed from a group can no longer report or see read state.
#[laravel::test(app = node)]
async fn removed_member_is_refused(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let carol = world.member("carol").await;
    let (_, group) = conversation(&alice, "GROUP", &[&bob, &carol], Some("Proje")).await;
    let message = send(&carol, &group, "carol yazdı").await;
    let hello = send(&alice, &group, "merhaba").await;
    alice
        .client
        .patch(
            &format!("/api/v1/conversations/{}/members", group.conversation_id),
            json!({"expectedVersion": group.version, "removeUserIds": [carol.user_id]}),
        )
        .await
        .expect(200);
    assert_eq!(read(&carol, group.conversation_id, id_of(&hello)).await, 404);
    carol
        .client
        .get(&format!("/api/v1/conversations/{}/receipts", group.conversation_id))
        .await
        .expect(404);
    // Bob still reads; carol's earlier message is no longer shown to her.
    assert_eq!(read(&bob, group.conversation_id, id_of(&hello)).await, 204);
    let _ = message;
    assert_eq!(reads_count().await, 2, "bob read carol's and alice's messages");
}

/// Organisation policy off: the edge refuses reports with 403, serves no read counts and drops
/// the read rows it held; the change is audited by field name.
#[laravel::test(app = node)]
async fn organisation_policy_off_refuses_and_hides(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    let message = send(&alice, &direct, "politika").await;
    assert_eq!(read(&bob, direct.conversation_id, id_of(&message)).await, 204);
    assert_eq!(reads_count().await, 1);

    set_policy(&world, false).await;
    assert_eq!(reads_count().await, 0, "existing read state is dropped");
    let refused = bob
        .client
        .post(
            "/api/v1/messages/read",
            json!({"conversationId": direct.conversation_id, "upToMessageId": id_of(&message)}),
        )
        .await;
    assert_eq!(refused.status, 403);
    assert_eq!(refused.json()["code"], "read_receipts_disabled");
    let shown = receipts(&alice, direct.conversation_id).await;
    assert!(!shown.reads_visible);
    assert_eq!(receipt(&shown, id_of(&message)).read_users, 0);
    let me = bob.client.get("/api/v1/me").await.expect(200).json();
    assert_eq!(
        me["readReceipts"],
        json!({"enabled": true, "organizationEnabled": false})
    );
    let audited = laravel::db::query!(
        "SELECT COUNT(*) FROM audit_events WHERE type = 'admin.settings.update' AND event LIKE '%readReceiptsEnabled%'"
    )
    .scalar::<i64>()
    .await
    .unwrap();
    assert_eq!(audited, Some(1));

    set_policy(&world, true).await;
    assert_eq!(read(&bob, direct.conversation_id, id_of(&message)).await, 204);
    assert_eq!(
        receipt(&receipts(&alice, direct.conversation_id).await, id_of(&message)).read_users,
        1
    );
}

/// WhatsApp rule: a user who turns receipts off sends none (the report is accepted and ignored)
/// and sees none of others' (no counts, no `message.read` hint).
#[laravel::test(app = node)]
async fn user_preference_off_neither_sends_nor_sees(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    let to_bob = send(&alice, &direct, "bob'a").await;

    let off = set_preference(&bob, false).await;
    assert_eq!(off, json!({"enabled": false, "organizationEnabled": true}));
    assert_eq!(read(&bob, direct.conversation_id, id_of(&to_bob)).await, 204);
    assert_eq!(reads_count().await, 0, "bob's read is not recorded");
    assert_eq!(
        receipt(&receipts(&alice, direct.conversation_id).await, id_of(&to_bob)).read_users,
        0
    );
    let to_alice = send(&bob, &direct, "alice'e").await;
    assert_eq!(read(&alice, direct.conversation_id, id_of(&to_alice)).await, 204);
    let hidden = receipts(&bob, direct.conversation_id).await;
    assert!(!hidden.reads_visible, "bob does not see alice's read either");
    assert_eq!(receipt(&hidden, id_of(&to_alice)).read_users, 0);

    // Alice turns hers off: bob's reads are no longer pushed to or shown for her.
    set_preference(&bob, true).await;
    set_preference(&alice, false).await;
    let mut alice_ws = ws_connect(&world.node, &alice).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(read(&bob, direct.conversation_id, id_of(&to_bob)).await, 204);
    let quiet = tokio::time::timeout(std::time::Duration::from_millis(700), async {
        while let Some(Ok(frame)) = alice_ws.next().await {
            if let Ok(text) = frame.into_text()
                && text.contains("message.read")
            {
                return true;
            }
        }
        false
    })
    .await;
    assert!(!matches!(quiet, Ok(true)), "no message.read hint for alice");
    assert!(!receipts(&alice, direct.conversation_id).await.reads_visible);
    let audited = laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE type = 'user.preferences.update'")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(audited, Some(3));
}

/// Group: a message is read by all once every other member at send time read it; partial
/// counts are served on the way.
#[laravel::test(app = node)]
async fn group_counts_readers(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let carol = world.member("carol").await;
    let (_, group) = conversation(&alice, "GROUP", &[&bob, &carol], Some("Ekip")).await;
    let message = send(&alice, &group, "toplantı 3'te").await;
    let r = receipt(&receipts(&alice, group.conversation_id).await, id_of(&message));
    assert_eq!((r.read_users, r.recipient_users), (0, 2));
    assert_eq!(read(&bob, group.conversation_id, id_of(&message)).await, 204);
    let r = receipt(&receipts(&alice, group.conversation_id).await, id_of(&message));
    assert_eq!((r.read_users, r.recipient_users), (1, 2));
    assert_eq!(read(&carol, group.conversation_id, id_of(&message)).await, 204);
    let r = receipt(&receipts(&alice, group.conversation_id).await, id_of(&message));
    assert_eq!((r.read_users, r.recipient_users), (2, 2));
    // A member added later is not in the denominator of an earlier message.
    let dave = world.member("dave").await;
    let current: ConversationView = serde_json::from_slice(
        &alice
            .client
            .get(&format!("/api/v1/conversations/{}", group.conversation_id))
            .await
            .body,
    )
    .unwrap();
    alice
        .client
        .patch(
            &format!("/api/v1/conversations/{}/members", group.conversation_id),
            json!({"expectedVersion": current.version, "addUserIds": [dave.user_id]}),
        )
        .await
        .expect(200);
    assert_eq!(read(&dave, group.conversation_id, id_of(&message)).await, 404);
    let r = receipt(&receipts(&alice, group.conversation_id).await, id_of(&message));
    assert_eq!((r.read_users, r.recipient_users), (2, 2));
}

/// Read rows go with their message's TTL in the cleanup pass.
#[laravel::test(app = node)]
async fn cleanup_removes_expired_reads(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    let message = send(&alice, &direct, "süreli").await;
    assert_eq!(read(&bob, direct.conversation_id, id_of(&message)).await, 204);
    let report = app::transfers::cleanup::run_once().await.unwrap();
    assert_eq!(report.reads_purged, 0, "kept while the message TTL runs");
    assert_eq!(reads_count().await, 1);
    app.travel(31.days());
    let report = app::transfers::cleanup::run_once().await.unwrap();
    app.travel_back();
    assert_eq!(report.reads_purged, 1);
    assert_eq!(reads_count().await, 0);
    assert!(purge_events().await.is_empty(), "the day's total is not complete yet");
    // The next day's first pass writes the total: class and count, nobody's id.
    app.travel(32.days());
    app::transfers::cleanup::run_once().await.unwrap();
    app::transfers::cleanup::run_once().await.unwrap();
    app.travel_back();
    let events = purge_events().await;
    let reads: Vec<_> = events.iter().filter(|e| e["reasonCode"] == "message_reads:1").collect();
    assert_eq!(reads.len(), 1, "{events:?}");
    for event in &events {
        assert_eq!(event["actorRef"], "system");
        assert!(event.get("deviceRef").is_none() && event.get("transferRef").is_none());
    }
}

async fn purge_events() -> Vec<Value> {
    laravel::db::query!("SELECT event FROM audit_events WHERE type = 'retention.purge' ORDER BY seq")
        .select_as::<String>()
        .await
        .unwrap()
        .iter()
        .map(|e| serde_json::from_str(e).unwrap())
        .collect()
}

/// Turning the policy off deletes the read state at once, and says how much.
#[laravel::test(app = node)]
async fn turning_the_policy_off_records_the_deleted_count(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    set_policy(&world, false).await;
    assert!(purge_events().await.is_empty(), "nothing deleted, nothing written");
    set_policy(&world, true).await;
    let (_, direct) = conversation(&alice, "DIRECT", &[&bob], None).await;
    let message = send(&alice, &direct, "okundu").await;
    assert_eq!(read(&bob, direct.conversation_id, id_of(&message)).await, 204);
    set_policy(&world, false).await;
    let events = purge_events().await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["reasonCode"], "message_reads:1");
}
