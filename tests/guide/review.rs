//! Regression tests for the server review of 22.12.2026: dead sockets, query plans and counts,
//! idle writes, races and error paths.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use app::services::audit::{self, Event};
use app::services::support::{data_dir, now_ms, tx};
use app::testing::{Limits, set_limits};
use app::transfers::cleanup;
use futures_util::StreamExt;
use guide_contracts::{RECEIPT_KIND, ReceiptBody, TransferState};
use laravel::db;
use laravel::testing::prelude::*;
use serde_json::json;

use crate::support::World;
use crate::transfers::{create, plain, seal, show, upload, ws_connect};

fn node() -> Application {
    app::testing::node()
}

type Captured = Arc<Mutex<Vec<(String, usize)>>>;

/// Every statement this node runs from now on (SQL text, number of bindings).
fn capture() -> Captured {
    let seen = Captured::default();
    let sink = seen.clone();
    db::listen(move |query| {
        sink.lock().unwrap().push((query.sql.clone(), query.bindings.len()));
    });
    seen
}

async fn count(sql: &'static str) -> i64 {
    db::default_connection()
        .unwrap()
        .query(db::AssertSqlSafe(sql))
        .scalar::<i64>()
        .await
        .unwrap()
        .unwrap_or(0)
}

async fn append(kind: &str) {
    tx(async |_| {
        audit::append(Event::new(kind)).await?;
        Ok(())
    })
    .await
    .unwrap();
}

/// A peer that vanished without FIN never answers pings: its socket must leave the hub, while a
/// client that answers stays connected.
#[laravel::test(app = node)]
async fn a_socket_that_stops_answering_pings_is_closed(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    set_limits(Limits {
        ws_ping: Some(Duration::from_millis(400)),
        ..Default::default()
    });
    // Never polled, so tungstenite answers nothing; the TCP connection itself stays open.
    let _silent = ws_connect(&world.node, &alice).await;
    let mut live = ws_connect(&world.node, &bob).await;
    let reader = tokio::spawn(async move { while let Some(Ok(_)) = live.next().await {} });
    let hub = app::signaling::hub();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(hub.user_connections(&alice.user_id), 1);
    tokio::time::sleep(Duration::from_millis(3000)).await;
    assert_eq!(hub.user_connections(&alice.user_id), 0, "silent socket closed");
    assert_eq!(hub.user_connections(&bob.user_id), 1, "answering socket kept");
    assert!(!reader.is_finished());
    reader.abort();
}

/// The cleanup pass and `GET /transfers` never scan the tables that only grow. The statements
/// are captured as they run, so the plan is that of the real query.
#[laravel::test(app = node)]
async fn cleanup_queries_use_the_state_and_purge_indexes(app: Application) {
    let _world = World::new(&app).await;
    let seen = capture();
    cleanup::run_once().await.unwrap();
    let statements: Vec<_> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(sql, _)| sql.contains("transfers") || sql.contains("messages"))
        .cloned()
        .collect();
    let mut plans = Vec::new();
    for (sql, bindings) in statements {
        for detail in explain(&sql, bindings).await {
            plans.push((sql.clone(), detail));
        }
    }
    let scans: Vec<_> = plans
        .iter()
        .filter(|(_, detail)| {
            ["SCAN transfers", "SCAN t", "SCAN messages", "SCAN m"]
                .iter()
                .any(|scan| detail == scan || detail.starts_with(&format!("{scan} ")))
        })
        .collect();
    assert!(scans.is_empty(), "{scans:#?}");
    for index in ["transfers_state_expiry", "messages_open"] {
        assert!(
            plans.iter().any(|(_, detail)| detail.contains(index)),
            "{index} unused: {plans:#?}"
        );
    }
}

/// API and panel share one verification result, reused for a minute even while events arrive.
#[laravel::test(app = node)]
async fn the_chain_state_is_reused_while_new_events_arrive(app: Application) {
    let world = World::new(&app).await;
    let events = async || {
        let response = world.admin.get("/api/v1/admin/audit").await;
        response.expect(200);
        assert_eq!(response.json()["chain"]["ok"], true);
        response.json()["chain"]["events"].as_i64().unwrap()
    };
    let first = events().await;
    append("test.event").await;
    assert_eq!(events().await, first, "no second full verification within a minute");
    // The full check is never cached.
    assert!(audit::verify(None).await.unwrap().events > first);
}

/// List endpoints run a fixed number of statements, whatever the number of rows.
#[laravel::test(app = node)]
async fn list_endpoints_do_not_query_per_row(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let carol = world.member("carol").await;
    db::query!("UPDATE users SET directory_group = 'a'")
        .update()
        .await
        .unwrap();
    db::query!("UPDATE settings SET directory_scope = 'same_group'")
        .update()
        .await
        .unwrap();
    let paths = [
        "/api/v1/messages/pending",
        "/api/v1/conversations",
        "/api/v1/transfers",
        "/api/v1/directory",
    ];
    let seen = capture();
    let measure = async || {
        let mut out = Vec::new();
        for path in paths {
            seen.lock().unwrap().clear();
            let response = bob.client.get(path).await;
            response.expect(200);
            let rows = response.json().as_array().unwrap().len();
            out.push((path, rows, seen.lock().unwrap().len()));
        }
        out
    };
    let say = async |id, text: &str| {
        let set = crate::messaging::devices(&alice, id).await;
        let message = crate::messaging::seal(&alice, id, set.version, &set, text);
        crate::messaging::post(&alice, &message).await.expect(201);
    };

    db::query!("UPDATE users SET directory_group = 'b' WHERE id = {carol.user_id}")
        .update()
        .await
        .unwrap();
    let (_, direct) = crate::messaging::conversation(&alice, "DIRECT", &[&bob], None).await;
    say(direct.conversation_id, "bir").await;
    create(&alice, &bob, 10).await;
    let before = measure().await;

    db::query!("UPDATE users SET directory_group = 'a'")
        .update()
        .await
        .unwrap();
    let (_, group) = crate::messaging::conversation(&alice, "GROUP", &[&bob, &carol], Some("Ekip")).await;
    say(group.conversation_id, "iki").await;
    say(group.conversation_id, "üç").await;
    create(&alice, &bob, 10).await;
    let t = create(&alice, &bob, 3000).await;
    upload(&alice, &t, &seal(&t, &alice, &bob, &plain(3000))).await;
    let after = measure().await;

    for ((path, few, queries), (_, more, now)) in before.iter().zip(&after) {
        assert!(more > few, "{path}: {few} → {more} rows");
        assert_eq!(now, queries, "{path}: {few} → {more} rows");
    }

    // Same content as the single-item endpoints.
    let listed = bob.client.get("/api/v1/transfers").await.json();
    let listed = listed.as_array().unwrap();
    let mine = listed
        .iter()
        .find(|v| v["transferId"] == t.transfer_id.to_string())
        .unwrap();
    assert_eq!(mine["storedChunks"], json!([1]));
    assert_eq!(
        *mine,
        bob.client
            .get(&format!("/api/v1/transfers/{}", t.transfer_id))
            .await
            .json()
    );
    assert!(
        listed
            .iter()
            .filter(|v| v["transferId"] != mine["transferId"])
            .all(|v| v["storedChunks"] == json!([]))
    );
    for listed in bob.client.get("/api/v1/conversations").await.json().as_array().unwrap() {
        let id = listed["conversationId"].as_str().unwrap();
        let single = bob.client.get(&format!("/api/v1/conversations/{id}")).await.json();
        assert_eq!(*listed, single);
    }
    let pending = bob.client.get("/api/v1/messages/pending").await.json();
    let group_message = &pending.as_array().unwrap()[2];
    assert_eq!(group_message["deliveredDevices"], 1);
    assert_eq!(group_message["recipientDevices"], 3);
}

/// With nothing past its period the retention pass takes no permit and writes nothing.
#[laravel::test(app = node)]
async fn an_idle_retention_pass_writes_nothing(app: Application) {
    let _world = World::new(&app).await;
    let seen = capture();
    app::services::retention::enforce(now_ms()).await.unwrap();
    let writes: Vec<_> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(sql, _)| ["INSERT", "DELETE"].iter().any(|verb| sql.starts_with(verb)))
        .cloned()
        .collect();
    assert!(writes.is_empty(), "{writes:?}");
}

/// The worker selects dead leases before its transaction: a lease the recipient took in between
/// survives, a dead one is released.
#[laravel::test(app = node)]
async fn a_lease_renewed_after_the_selection_is_not_released(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let t = create(&alice, &bob, 3000).await;
    let queued = upload(&alice, &t, &seal(&t, &alice, &bob, &plain(3000))).await;
    let id = t.transfer_id.to_string();
    bob.client
        .post(
            &format!("/api/v1/transfers/{id}/lease"),
            json!({"kind": "download", "expectedVersion": queued.version}),
        )
        .await
        .expect(200);
    assert!(!cleanup::release_dead_lease(&id).await.unwrap());
    assert_eq!(show(&bob, &id).await.state, TransferState::Downloading);
    assert_eq!(count("SELECT COUNT(*) FROM leases WHERE active = 1").await, 1);

    db::query!("UPDATE leases SET expires_at = 1").update().await.unwrap();
    assert!(cleanup::release_dead_lease(&id).await.unwrap());
    assert_eq!(show(&bob, &id).await.state, TransferState::Queued);
}

/// A chunk whose row cannot be stored leaves no file behind.
#[laravel::test(app = node)]
async fn a_chunk_that_cannot_be_recorded_leaves_no_file(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let t = create(&alice, &bob, 10).await;
    let sealed = seal(&t, &alice, &bob, &plain(10));
    alice
        .client
        .put_json(
            &format!("/api/v1/transfers/{}/envelope", t.transfer_id),
            &sealed.envelope,
        )
        .await
        .expect(200);
    db::query!("CREATE TRIGGER refuse_chunks BEFORE INSERT ON chunks BEGIN SELECT RAISE(ABORT, 'test'); END")
        .statement()
        .await
        .unwrap();
    alice
        .client
        .send(
            "PUT",
            &format!("/api/v1/transfers/{}/chunks/1", t.transfer_id),
            &[("content-type", "application/octet-stream")],
            sealed.chunks[0].clone(),
        )
        .await
        .expect(500);
    assert!(app::transfers::store::all_keys().is_empty());
}

/// The same receipt posted twice at once answers like a sequential repeat: the stored receipt.
#[laravel::test(app = node)]
async fn the_same_receipt_twice_at_once_is_answered_twice(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let principal = app::services::auth::Principal {
        user_id: bob.user_id.clone(),
        roles: vec![guide_contracts::Role::User],
        session_id: None,
        device_id: Some(bob.device_id.clone()),
        cert_fingerprint: bob.identity.fingerprint.clone(),
        ip: "127.0.0.1".parse().unwrap(),
    };
    for _ in 0..5 {
        let t = create(&alice, &bob, 10).await;
        let sealed = seal(&t, &alice, &bob, &plain(10));
        let queued = upload(&alice, &t, &sealed).await;
        let id = t.transfer_id.to_string();
        bob.client
            .post(
                &format!("/api/v1/transfers/{id}/lease"),
                json!({"kind": "download", "expectedVersion": queued.version}),
            )
            .await
            .expect(200);
        let receipt = guide_crypto::sign_receipt(
            &bob.keys,
            ReceiptBody {
                kind: RECEIPT_KIND.into(),
                transfer_id: t.transfer_id,
                envelope_hash: sealed.envelope.envelope_hash.clone(),
                recipient_device_id: t.recipient_device_id,
                saved_at: "2026-12-16T12:00:00Z".into(),
                result: "saved".into(),
            },
        )
        .unwrap();
        let post = || app::transfers::post_receipt(&principal, &id, receipt.clone());
        let (a, b, c) = tokio::join!(post(), post(), post());
        for answer in [a, b, c] {
            assert_eq!(answer.expect("stored receipt").receipt, receipt);
        }
    }
    assert_eq!(count("SELECT COUNT(*) FROM receipts").await, 5);
}

/// A second process (here: a second node on the same database file) holding the write lock makes
/// a transaction wait, not fail, and the audit chain stays whole.
#[laravel::test(app = node)]
async fn a_writer_in_another_process_delays_transactions_instead_of_failing_them(app: Application) {
    let _world = World::new(&app).await;
    let other = app::testing::node_in(&data_dir());
    let (held, holding) = tokio::sync::oneshot::channel();
    let writer = tokio::spawn(async move {
        other
            .scope(async || {
                tx(async |_| {
                    audit::append(Event::new("test.other")).await?;
                    let _ = held.send(());
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    Ok(())
                })
                .await
                .unwrap();
            })
            .await;
    });
    holding.await.unwrap();
    append("test.mine").await;
    writer.await.unwrap();
    let report = audit::verify(None).await.unwrap();
    assert!(report.ok(), "{:?}", report.problems);
    assert_eq!(
        count("SELECT COUNT(*) FROM audit_events WHERE type IN ('test.other', 'test.mine')").await,
        2
    );
}

/// `backup:create` beside a writing node: its audit event must not collide with the node's.
#[laravel::test(app = node)]
async fn a_backup_beside_a_writer_is_recorded(app: Application) {
    let _world = World::new(&app).await;
    let outside = app::testing::fresh_dir();
    std::fs::create_dir_all(&outside).unwrap();
    let key_file = outside.join("backup.key");
    std::fs::write(&key_file, [7u8; 32]).unwrap();
    let out = outside.join("node.gbk");
    let other = app::testing::node_in(&data_dir());
    let (held, holding) = tokio::sync::oneshot::channel();
    let written = out.clone();
    let writer = tokio::spawn(async move {
        other
            .scope(async || {
                tx(async |_| {
                    audit::append(Event::new("test.other")).await?;
                    let _ = held.send(());
                    // Commit once the backup file exists and its audit event is waiting.
                    while !written.exists() {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    tokio::time::sleep(Duration::from_millis(1000)).await;
                    Ok(())
                })
                .await
                .unwrap();
            })
            .await;
    });
    holding.await.unwrap();
    app.command(&format!(
        "backup:create --out {} --key-file {}",
        out.display(),
        key_file.display()
    ))
    .await
    .assert_successful();
    writer.await.unwrap();
    assert_eq!(
        count("SELECT COUNT(*) FROM audit_events WHERE type = 'backup.created'").await,
        1
    );
    assert!(audit::verify(None).await.unwrap().ok());
}

/// `guide:cleanup` runs in its own process, without sockets: hints stay queued for the node.
#[laravel::test(app = node)]
async fn the_cleanup_command_leaves_hints_to_the_serving_process(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    create(&alice, &bob, 10).await;
    db::query!("UPDATE transfers SET expires_at = 1")
        .update()
        .await
        .unwrap();
    app.command("guide:cleanup").await.assert_successful();
    assert_eq!(count("SELECT COUNT(*) FROM transfers WHERE state = 'EXPIRED'").await, 1);
    let pending = "SELECT COUNT(*) FROM outbox WHERE kind = 'notify' AND state = 'PENDING'";
    assert_eq!(count(pending).await, 1);
    cleanup::run_once().await.unwrap();
    assert_eq!(count(pending).await, 0);
}

/// The query plan of a captured statement, one line per step.
async fn explain(sql: &str, bindings: usize) -> Vec<String> {
    let mut query = db::default_connection()
        .unwrap()
        .query(db::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")));
    for _ in 0..bindings {
        query = query.bind(0_i64);
    }
    let rows = query.select().await.unwrap();
    rows.iter().map(|row| row.try_get("detail").unwrap()).collect()
}

/// Makes every new disposal record fail, like a crash or a full disk at that point.
async fn break_disposal_records() {
    db::query!(
        "CREATE TRIGGER test_no_records BEFORE INSERT ON disposal_records BEGIN SELECT RAISE(ABORT, 'test'); END"
    )
    .unprepared()
    .await
    .unwrap();
}

async fn repair_disposal_records() {
    db::query!("DROP TRIGGER test_no_records").unprepared().await.unwrap();
}

/// Deletion and its evidence are one transaction: when the record cannot be written nothing
/// counts as deleted, and the next pass records what was really there.
#[laravel::test(app = node)]
async fn a_failed_disposal_record_leaves_no_unrecorded_deletion(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let t = create(&alice, &bob, 40_000).await;
    let sealed = seal(&t, &alice, &bob, &plain(40_000));
    assert_eq!(upload(&alice, &t, &sealed).await.state, TransferState::Queued);
    let (_, direct) = crate::messaging::conversation(&alice, "DIRECT", &[&bob], None).await;
    let set = crate::messaging::devices(&alice, direct.conversation_id).await;
    let message = crate::messaging::seal(&alice, direct.conversation_id, set.version, &set, "merhaba");
    crate::messaging::post(&alice, &message).await.expect(201);
    let (chunks, bytes) = (
        count("SELECT COUNT(*) FROM chunks").await,
        count("SELECT SUM(cipher_len) FROM chunks").await,
    );
    assert!(chunks > 0 && bytes > 0);

    app.travel(40.days());
    break_disposal_records().await;
    let _ = cleanup::run_once().await;
    assert_eq!(count("SELECT COUNT(*) FROM messages WHERE body IS NULL").await, 0);
    assert_eq!(count("SELECT COUNT(*) FROM chunks").await, chunks);

    // A restart in between must not forget what the unlinked files were.
    cleanup::reconcile().await.unwrap();
    repair_disposal_records().await;
    cleanup::run_once().await.unwrap();
    app.travel_back();
    assert_eq!(count("SELECT COUNT(*) FROM chunks").await, 0);
    let transfer = "FROM disposal_records WHERE subject_kind = 'transfer'";
    assert_eq!(count("SELECT COUNT(*) FROM disposal_records").await, 2);
    for (column, expected) in [("objects", chunks), ("bytes", bytes), ("physical_verified", 1)] {
        let value = db::default_connection()
            .unwrap()
            .query(db::AssertSqlSafe(format!("SELECT {column} {transfer}")))
            .scalar::<i64>()
            .await
            .unwrap();
        assert_eq!(value, Some(expected), "{column}");
    }
    assert_eq!(
        count("SELECT COUNT(*) FROM disposal_records WHERE subject_kind = 'message' AND physical_verified = 1").await,
        1
    );
    assert_eq!(
        count("SELECT COUNT(*) FROM audit_events WHERE type IN ('message.purged', 'transfer.disposed')").await,
        2
    );
}

/// A pass that stopped between the deletion and the WAL checkpoint leaves a record without
/// physical evidence. The next pass completes it, once; nothing else about it can change.
#[laravel::test(app = node)]
async fn open_physical_evidence_is_completed_once(app: Application) {
    let _world = World::new(&app).await;
    let now = app::services::support::now_ms();
    db::query!(
        "INSERT INTO disposal_records (subject_kind, message_id, method, objects, bytes, verified, result, created_at)
         VALUES ('message', 'm-1', 'sealed message body nulled in place', 1, 10, 1, 'DONE', {now})"
    )
    .insert()
    .await
    .unwrap();
    let rewrite = db::query!("UPDATE disposal_records SET physical_method = 'x', bytes = 0")
        .update()
        .await;
    assert!(rewrite.is_err(), "only the physical evidence may be added");
    cleanup::run_once().await.unwrap();
    assert_eq!(
        count("SELECT COUNT(*) FROM disposal_records WHERE physical_verified = 1 AND physical_method IS NOT NULL")
            .await,
        1
    );
    let again = db::query!("UPDATE disposal_records SET physical_method = 'x', physical_verified = 0")
        .update()
        .await;
    assert!(again.is_err(), "completed evidence is final");
}

/// `GET /transfers` finds a user's rows through the user indexes; the plan is that of the
/// statement as it ran.
#[laravel::test(app = node)]
async fn the_transfer_list_uses_the_user_indexes(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let seen = capture();
    alice.client.get("/api/v1/transfers").await.expect(200);
    let (sql, bindings) = seen
        .lock()
        .unwrap()
        .iter()
        .find(|(sql, _)| sql.contains("recipient_user_id = ") && sql.contains("ORDER BY created_at DESC"))
        .cloned()
        .expect("list statement");
    let plan = explain(&sql, bindings).await.join("\n");
    assert!(
        plan.contains("transfers_sender_user") && plan.contains("transfers_recipient_user"),
        "{plan}"
    );
}
