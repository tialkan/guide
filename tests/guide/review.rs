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
    audit::verify_cached().await.unwrap();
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

/// Whether the plan walks one of `tables` from end to end. SQLite names a `MAX()` over a whole table
/// "SEARCH" too, but then without an index.
fn scans(plan: &[String], tables: &[&str]) -> bool {
    plan.iter().any(|step| {
        tables.iter().any(|t| {
            step == &format!("SCAN {t}") || step.starts_with(&format!("SCAN {t} ")) || step == &format!("SEARCH {t}")
        })
    })
}

/// Disposal, lease and retention statements run every pass or for every transfer: none of them
/// reads a table that only grows from end to end.
#[laravel::test(app = node)]
async fn disposal_and_retention_never_scan_the_growing_tables(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let t = create(&alice, &bob, 10).await;
    upload(&alice, &t, &seal(&t, &alice, &bob, &plain(10))).await;
    db::query!("UPDATE transfers SET expires_at = 1")
        .update()
        .await
        .unwrap();
    create(&alice, &bob, 10).await;
    db::query!("UPDATE transfers SET state = 'DIRECT' WHERE state = 'PREPARING'")
        .update()
        .await
        .unwrap();
    let seen = capture();
    app::transfers::enforce_route_timers().await.unwrap();
    let report = cleanup::run_once().await.unwrap();
    assert_eq!(report.disposed, 1);
    let statements: Vec<_> = seen.lock().unwrap().clone();
    let tables = [
        "leases",
        "l",
        "idempotency",
        "outbox",
        "o",
        "messages",
        "message_reads",
        "refresh_tokens",
        "receipts",
        "disposal_records",
    ];
    let mut checked = 0;
    for (sql, bindings) in statements {
        if !tables.iter().any(|t| t.len() > 1 && sql.contains(t)) || sql.starts_with("EXPLAIN") {
            continue;
        }
        let plan = explain(&sql, bindings).await;
        // `ORDER BY id LIMIT 1` reads one row.
        if sql.starts_with("SELECT") && sql.contains("LIMIT 1") && !sql.contains("LIMIT 100") {
            continue;
        }
        checked += 1;
        assert!(!scans(&plan, &tables), "{sql}\n{plan:#?}");
    }
    assert!(checked > 10, "{checked}");
}

/// 20,000 transfers cancelled before any upload wait in the queue; the content somebody else
/// cancelled after them still goes in the next pass.
#[laravel::test(app = node)]
async fn a_flood_of_cancelled_transfers_does_not_delay_other_disposals(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let t = create(&alice, &bob, 10).await;
    let id = t.transfer_id.to_string();
    db::query!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000)
         INSERT INTO transfers (id, sender_user_id, sender_device_id, sender_key_version, recipient_user_id, recipient_device_id,
            recipient_key_version, size_bytes, chunk_count, state, route, version, created_at, expires_at, updated_at, cleanup_state)
         SELECT 'flood-' || i, sender_user_id, sender_device_id, 1, recipient_user_id, recipient_device_id, 1, 10, 1, 'CANCELLED',
            'NONE', 2, created_at, expires_at, updated_at, 'PENDING' FROM n JOIN transfers t WHERE t.id = {id}"
    )
    .insert()
    .await
    .unwrap();
    db::query!(
        "INSERT INTO outbox (kind, transfer_id, state, created_at, updated_at)
         SELECT 'cleanup', id, 'PENDING', 1, 1 FROM transfers WHERE id LIKE 'flood-%'"
    )
    .insert()
    .await
    .unwrap();
    let mine = create(&bob, &alice, 3000).await;
    let queued = upload(&bob, &mine, &seal(&mine, &bob, &alice, &plain(3000))).await;
    bob.client
        .post(
            &format!("/api/v1/transfers/{}/cancel", mine.transfer_id),
            json!({"expectedVersion": queued.version}),
        )
        .await
        .expect(200);
    let started = std::time::Instant::now();
    let report = cleanup::run_once().await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "the pass has a time budget"
    );
    assert!(report.disposed > 100, "{report:?}");
    assert!(app::transfers::store::all_keys().is_empty(), "bob's chunks are gone");
}

/// A job that fails is tried once per pass, and does not keep the next ones from running.
#[laravel::test(app = node)]
async fn a_failing_cleanup_job_is_tried_once_per_pass(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let (bad, good) = (create(&alice, &bob, 10).await, create(&alice, &bob, 10).await);
    db::query!(
        "CREATE TRIGGER test_one_fails BEFORE INSERT ON disposal_records WHEN NEW.transfer_id = (SELECT MIN(transfer_id) FROM outbox WHERE kind = 'cleanup')
         BEGIN SELECT RAISE(ABORT, 'test'); END"
    )
    .unprepared()
    .await
    .unwrap();
    for t in [&bad, &good] {
        alice
            .client
            .post(
                &format!("/api/v1/transfers/{}/cancel", t.transfer_id),
                json!({"expectedVersion": t.version}),
            )
            .await
            .expect(200);
    }
    let report = cleanup::run_once().await.unwrap();
    assert_eq!((report.disposed, report.retried), (1, 1));
    assert_eq!(
        count("SELECT attempts FROM outbox WHERE kind = 'cleanup' AND state = 'RETRY'").await,
        1
    );
    db::query!("DROP TRIGGER test_one_fails").unprepared().await.unwrap();
    assert_eq!(cleanup::run_once().await.unwrap().disposed, 1);
}

/// Refresh tokens go with the end of their session, the session row 30 days later. A live session
/// keeps its used tokens: reuse is still detected.
#[laravel::test(app = node)]
async fn ended_sessions_lose_their_tokens_and_live_ones_detect_reuse(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let device = world.node.client(Some(&alice.identity));
    let login = device
        .post(
            "/api/v1/auth/login",
            json!({"username": "alice", "password": crate::support::PASSWORD}),
        )
        .await
        .json();
    let used = json!({"refreshToken": login["refreshToken"]});
    device.post("/api/v1/auth/refresh", used.clone()).await.expect(200);
    let now = now_ms();
    db::query!("UPDATE auth_sessions SET revoked_at = {now} WHERE user_id = {bob.user_id}")
        .update()
        .await
        .unwrap();
    db::query!(
        "INSERT INTO sessions (id, ip_address, user_agent, payload, last_activity)
         VALUES ('eski', '10.0.0.9', 'tarayıcı', '', '2026-01-01 00:00:00')"
    )
    .insert()
    .await
    .unwrap();
    let active = laravel::now().timestamp();
    db::query!("INSERT INTO sessions (id, payload, last_activity) VALUES ('yeni', '', {active})")
        .insert()
        .await
        .unwrap();
    cleanup::run_once().await.unwrap();
    assert_eq!(count("SELECT COUNT(*) FROM sessions WHERE id = 'eski'").await, 0);
    assert_eq!(count("SELECT COUNT(*) FROM sessions WHERE id = 'yeni'").await, 1);
    let tokens =
        "SELECT COUNT(*) FROM refresh_tokens r JOIN auth_sessions s ON s.id = r.session_id WHERE s.revoked_at IS";
    assert_eq!(
        db::default_connection()
            .unwrap()
            .query(db::AssertSqlSafe(format!("{tokens} NOT NULL")))
            .scalar::<i64>()
            .await
            .unwrap(),
        Some(0)
    );
    let ended = "SELECT COUNT(*) FROM auth_sessions WHERE revoked_at IS NOT NULL";
    assert_eq!(count(ended).await, 1, "the session row stays");
    app.travel(11.seconds());
    let reuse = device.post("/api/v1/auth/refresh", used).await;
    reuse.expect(401);
    assert_eq!(reuse.code(), "refresh_reused");
    app.travel(31.days());
    cleanup::run_once().await.unwrap();
    app.travel_back();
    assert_eq!(count("SELECT COUNT(*) FROM auth_sessions").await, 0);
}

/// The log is read in bounded pages, so its size never decides how much memory or connection time a
/// verification takes; a changed row, a gap and a rewritten checkpoint are still found.
#[laravel::test(app = node)]
async fn the_chain_is_verified_in_pages(app: Application) {
    let _world = World::new(&app).await;
    append("test.event").await;
    audit::checkpoint().await.unwrap();
    append("test.event").await;
    let seen = capture();
    assert!(audit::verify(None).await.unwrap().ok());
    let reads: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|(sql, _)| sql.clone())
        .filter(|sql| sql.contains("FROM audit_events") || sql.contains("FROM checkpoints"))
        .collect();
    assert!(
        !reads.is_empty() && reads.iter().all(|sql| sql.contains("LIMIT")),
        "{reads:#?}"
    );
    db::query!("DROP TRIGGER audit_events_no_update")
        .statement()
        .await
        .unwrap();
    db::query!("UPDATE audit_events SET event = replace(event, 'ok', 'no') WHERE seq = 2")
        .update()
        .await
        .unwrap();
    let report = audit::verify(None).await.unwrap();
    assert_eq!(report.problems, ["seq 2: event modified (hash mismatch)"]);
}

/// Measurement (kapasite-4), not part of the ordinary run: one million events, less than 50 MB more
/// memory. Needs about 1 GB of free disk.
#[ignore = "writes a database of about 600 MB"]
#[laravel::test(app = node)]
async fn a_million_events_are_verified_in_bounded_memory(app: Application) {
    crate::support::migrate(&app).await;
    let key = [0u8; 32];
    let b64 = |bytes: &[u8]| app::services::support::b64(bytes);
    let (mut prev, mut seq) = (key, 0i64);
    for _ in 0..1000 {
        let mut rows = Vec::with_capacity(1000);
        for _ in 0..1000 {
            seq += 1;
            let event = json!({"seq": seq, "at": "2026-12-28T00:00:00Z", "type": "message.stored", "result": "ok", "nodeId": "test-node",
                "actorRef": "85191ad6-8ca7-4616-ba27-e0130cd7a959", "deviceRef": "85191ad6-8ca7-4616-ba27-e0130cd7a959"});
            let hash = guide_crypto::audit_next_hash(&prev, &event).unwrap();
            rows.push(json!({"seq": seq, "event": event.to_string(), "prev": b64(&prev), "hash": b64(&hash)}));
            prev = hash;
        }
        let rows = serde_json::to_string(&rows).unwrap();
        db::query!(
            "INSERT INTO audit_events (seq, at, type, event, prev_hash, hash)
             SELECT json_extract(value, '$.seq'), 1, 'message.stored', json_extract(value, '$.event'),
                    json_extract(value, '$.prev'), json_extract(value, '$.hash') FROM json_each({rows})"
        )
        .insert()
        .await
        .unwrap();
    }
    let rss = || -> i64 {
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
    };
    let before = rss();
    let peak = Arc::new(std::sync::atomic::AtomicI64::new(before));
    let seen = peak.clone();
    let sampler = std::thread::spawn(move || {
        while Arc::strong_count(&seen) > 1 {
            seen.fetch_max(rss(), std::sync::atomic::Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    let started = std::time::Instant::now();
    let report = audit::verify(None).await.unwrap();
    let elapsed = started.elapsed();
    let grown = (peak.load(std::sync::atomic::Ordering::Relaxed) - before) / 1024;
    drop(peak);
    sampler.join().unwrap();
    println!("1M rows: {elapsed:?}, +{grown} MB");
    assert!(report.ok() && report.events == 1_000_000);
    assert!(grown < 50, "{grown} MB");
}

/// One verification at a time: callers beside a running one share its result.
#[laravel::test(app = node)]
async fn concurrent_callers_share_one_verification(app: Application) {
    let _world = World::new(&app).await;
    let seen = capture();
    let (a, b, c) = tokio::join!(audit::verify_cached(), audit::verify_cached(), audit::verify_cached());
    let at = a.unwrap().at;
    assert!(b.unwrap().at == at && c.unwrap().at == at);
    let runs = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(sql, _)| sql.contains("FROM audit_periods ORDER BY id"))
        .count();
    assert_eq!(runs, 1);
    assert_eq!(audit::last_verified().unwrap().at, at);
}

struct BackupFiles {
    dir: std::path::PathBuf,
    key: std::path::PathBuf,
}

impl BackupFiles {
    const SECRET: [u8; 32] = [7u8; 32];

    fn new() -> Self {
        let dir = app::testing::fresh_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("backup.key");
        std::fs::write(&key, Self::SECRET).unwrap();
        Self { dir, key }
    }

    fn command(&self, command: &str, name: &str, extra: &str) -> String {
        let option = if command == "backup:create" { "--out" } else { "--in" };
        format!(
            "{command} {option} {} --key-file {}{extra}",
            self.dir.join(name).display(),
            self.key.display()
        )
    }
}

/// A plain copy that a power cut left in `tmp` goes with the next backup and the next start, but not
/// the copy of a backup that is running.
#[laravel::test(app = node)]
async fn stale_backup_copies_are_removed_and_a_running_one_is_not(app: Application) {
    let _world = World::new(&app).await;
    let tmp = data_dir().join("tmp");
    let stale = || {
        std::fs::create_dir_all(&tmp).unwrap();
        for suffix in ["", "-wal", "-journal"] {
            std::fs::write(tmp.join(format!("backup-eski.sqlite{suffix}")), "x").unwrap();
        }
    };
    let left = || std::fs::read_dir(&tmp).unwrap().count();
    stale();
    let running = app::services::node_lock::try_backup_lock(&data_dir()).unwrap().unwrap();
    cleanup::reconcile().await.unwrap();
    assert_eq!(left(), 3, "a backup is running");
    drop(running);
    cleanup::reconcile().await.unwrap();
    assert_eq!(left(), 0);
    stale();
    let files = BackupFiles::new();
    app.command(&files.command("backup:create", "node.gbk", ""))
        .await
        .assert_successful();
    assert_eq!(left(), 0);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777, 0o700);
    let last = app::services::backup::last_success().await.unwrap().unwrap();
    assert!((now_ms() - last).abs() < 60_000);
}

/// Rows with an address or a login attempt stay out of the backup.
#[laravel::test(app = node)]
async fn a_backup_carries_no_sessions_or_login_traces(app: Application) {
    let world = World::new(&app).await;
    world.member("alice").await;
    for sql in [
        "INSERT INTO sessions (id, ip_address, user_agent, payload, last_activity) VALUES ('s', '10.11.12.13', 'tarayici-xyz', '', '2099-01-01 00:00:00')",
        "INSERT INTO login_failures (username, source_hash, failures, updated_at) VALUES ('alice', 'h', 1, 1)",
        "INSERT INTO challenges (id, challenge, cert_fingerprint, expires_at, created_at) VALUES ('c', 'c', 'f', 1, 1)",
    ] {
        db::default_connection().unwrap().query(sql).insert().await.unwrap();
    }
    let files = BackupFiles::new();
    app.command(&files.command("backup:create", "node.gbk", ""))
        .await
        .assert_successful();
    let sealed = std::fs::read(files.dir.join("node.gbk")).unwrap();
    let copy = files.dir.join("copy.sqlite");
    let plain = app::services::backup::open(&BackupFiles::SECRET, &sealed).unwrap();
    assert!(!plain.windows(11).any(|w| w == b"10.11.12.13"));
    std::fs::write(&copy, plain).unwrap();
    let path = copy.display().to_string();
    db::query!("ATTACH DATABASE {path} AS copy").statement().await.unwrap();
    for table in ["sessions", "login_failures", "challenges"] {
        let rows = db::default_connection()
            .unwrap()
            .query(db::AssertSqlSafe(format!("SELECT COUNT(*) FROM copy.{table}")))
            .scalar::<i64>()
            .await
            .unwrap();
        assert_eq!(rows, Some(0), "{table}");
    }
    assert_eq!(count("SELECT COUNT(*) FROM copy.users").await, 2);
    db::query!("DETACH DATABASE copy").statement().await.unwrap();
}

/// A damaged database gives no backup, and a damaged backup is restored only with `--force`.
#[laravel::test(app = node)]
async fn a_corrupt_database_is_neither_backed_up_nor_restored_silently(app: Application) {
    let _world = World::new(&app).await;
    let files = BackupFiles::new();
    db::query!("PRAGMA foreign_keys = OFF").statement().await.unwrap();
    db::query!(
        "INSERT INTO device_keys (device_id, version, sign_public_key, wrap_public_key, fingerprint, created_at)
         VALUES ('yok', 1, 's', 'w', 'f', 1)"
    )
    .insert()
    .await
    .unwrap();
    app.command(&files.command("backup:create", "bad.gbk", ""))
        .await
        .assert_failed();
    assert!(!files.dir.join("bad.gbk").exists());
    assert_eq!(
        count("SELECT COUNT(*) FROM audit_events WHERE type = 'backup.created'").await,
        0
    );

    // As an older version, which did not look, would have written it.
    let copy = files.dir.join("copy.sqlite").display().to_string();
    db::query!("VACUUM INTO {copy}").statement().await.unwrap();
    let sealed = app::services::backup::seal(&BackupFiles::SECRET, &std::fs::read(&copy).unwrap()).unwrap();
    std::fs::write(files.dir.join("old.gbk"), sealed).unwrap();
    let target = app::testing::fresh_dir();
    let restored = app::testing::node_in(&target);
    restored
        .command(&files.command("backup:restore", "old.gbk", ""))
        .await
        .assert_failed();
    assert_eq!(
        std::fs::read_dir(&target)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("guide.sqlite"))
            .count(),
        0,
        "the node's database is untouched and no plain copy is left"
    );
    restored
        .command(&files.command("backup:restore", "old.gbk", " --force"))
        .await
        .assert_successful();
}

/// The process dies right after the restored database took its place: the next start finishes the
/// restore. The checkpoint files of the replaced log are aside, so an export to a new target works.
#[laravel::test(app = node)]
async fn an_interrupted_restore_is_finished_by_the_next_start(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let t = create(&alice, &bob, 3000).await;
    upload(&alice, &t, &seal(&t, &alice, &bob, &plain(3000))).await;
    audit::checkpoint().await.unwrap();
    let files = BackupFiles::new();
    app.command(&files.command("backup:create", "node.gbk", ""))
        .await
        .assert_successful();
    // `backup.created` is written after the copy.
    let last = count("SELECT MAX(seq) FROM audit_events").await - 1;

    // The same node on a new disk: its key files are kept apart from the database.
    let target = app::testing::fresh_dir();
    let restored = app::testing::node_in(&target);
    std::fs::create_dir_all(target.join("keys")).unwrap();
    std::fs::copy(data_dir().join("keys/audit.key"), target.join("keys/audit.key")).unwrap();
    restored
        .scope(async || {
            let old = data_dir().join("checkpoints").join("000000000001.json");
            guide_pki::write_file(&old, b"{}", 0o600).unwrap();
            let manager = laravel::container::resolve::<db::DatabaseManager>().await.unwrap();
            let report = app::services::backup::replace_with_backup(
                &manager,
                &BackupFiles::SECRET,
                &files.dir.join("node.gbk"),
                false,
            )
            .await
            .unwrap();
            assert_eq!(report.backup_last_seq, last);
            assert_eq!(count("SELECT COUNT(*) FROM transfers WHERE state = 'QUEUED'").await, 1);

            let mut edge = crate::support::EdgeProcess::start(&world.pki).await;
            edge.terminate();
            assert!(edge.wait().await.success());
            assert_eq!(
                count("SELECT COUNT(*) FROM transfers WHERE reason = 'RESTORED_WITHOUT_DATA'").await,
                1
            );
            assert_eq!(
                count("SELECT COUNT(*) FROM sqlite_master WHERE name = 'restore_pending'").await,
                0
            );
            let events = db::query!("SELECT event FROM audit_events WHERE type = 'backup.restored'")
                .select_as::<String>()
                .await
                .unwrap();
            assert_eq!(events.len(), 1);
            assert!(
                events[0].contains(&format!("RESTORED_WITHOUT_DATA seq {last}")),
                "{events:?}"
            );
            assert!(app::services::backup::finish_restore().await.unwrap().is_none());
            assert!(!old.exists(), "moved aside");

            let target = app::testing::fresh_dir();
            std::fs::create_dir_all(&target).unwrap();
            audit::export_checkpoint(&target).await.unwrap();
            let report = audit::verify(None).await.unwrap();
            assert!(report.ok(), "{:?}", report.problems);
        })
        .await;
}

/// A backup from before the last migration: the restore says what is missing and changes nothing.
#[laravel::test(app = node)]
async fn a_restore_reports_pending_migrations_without_running_them(app: Application) {
    let _world = World::new(&app).await;
    db::query!("DELETE FROM migrations WHERE migration = '2026_12_28_001000_cleanup_indexes'")
        .delete()
        .await
        .unwrap();
    let files = BackupFiles::new();
    app.command(&files.command("backup:create", "node.gbk", ""))
        .await
        .assert_successful();
    let restored = app::testing::node_in(&app::testing::fresh_dir());
    restored
        .scope(async || {
            let manager = laravel::container::resolve::<db::DatabaseManager>().await.unwrap();
            let report =
                app::services::backup::restore(&manager, &BackupFiles::SECRET, &files.dir.join("node.gbk"), false)
                    .await
                    .unwrap();
            assert_eq!(report.pending_migrations, ["2026_12_28_001000_cleanup_indexes"]);
            assert_eq!(
                count("SELECT COUNT(*) FROM migrations WHERE migration LIKE '%001000%'").await,
                0
            );
        })
        .await;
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
