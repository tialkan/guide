//! Last findings round: F-06, F-07, F-14, F-15, F-17, F-18, F-21, F-27.

use laravel::testing::prelude::*;
use serde_json::json;

use crate::support::World;

fn node() -> Application {
    app::testing::node()
}

const DAY_MS: i64 = 86_400_000;

/// F-27: `/me` carries the organisation P2P policy; the administrator may only narrow it.
#[laravel::test(app = node)]
async fn me_carries_the_p2p_policy_and_it_only_narrows(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let me = alice.client.get("/api/v1/me").await;
    me.expect(200);
    let policy = &me.json()["p2pPolicy"];
    assert_eq!(
        policy["allowedCidrs"],
        json!(guide_contracts::DEFAULT_PRIVATE_CIDRS),
        "empty allow-list: ADR 0006 default"
    );
    assert_eq!(policy["allowMdns"], false);
    // The admin session has no device: no policy.
    assert!(world.admin.get("/api/v1/me").await.json().get("p2pPolicy").is_none());

    let version = world.admin.get("/api/v1/admin/settings").await.json()["version"]
        .as_i64()
        .unwrap();
    let outside = world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": version, "p2pCidrs": ["8.8.8.0/24"]}),
        )
        .await;
    outside.expect(400);
    assert_eq!(outside.code(), "p2p_cidr_outside_allowed");
    let wider = world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": version, "p2pCidrs": ["10.0.0.0/7"]}),
        )
        .await;
    wider.expect(400);
    world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": version, "p2pCidrs": ["127.0.0.0/8", "10.20.0.0/16"], "p2pAllowMdns": true}),
        )
        .await
        .expect(200);
    let policy = alice.client.get("/api/v1/me").await.json()["p2pPolicy"].clone();
    assert_eq!(policy["allowedCidrs"], json!(["127.0.0.0/8", "10.20.0.0/16"]));
    assert_eq!(policy["allowMdns"], true);
    assert_eq!(policy["version"], version + 1);

    // Narrowing the edge allow-list later drops P2P entries outside it (never kept wider).
    let version = version + 1;
    world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": version, "allowedCidrs": ["127.0.0.0/8"]}),
        )
        .await
        .expect(200);
    let policy = alice.client.get("/api/v1/me").await.json()["p2pPolicy"].clone();
    assert_eq!(policy["allowedCidrs"], json!(["127.0.0.0/8"]));
}

/// F-06: retention settings are bounded; the worker archives the expired audit period under a
/// signed close, the remaining chain still verifies and keeps growing, and disposal records
/// are removed only after their period (never by a plain DELETE).
#[laravel::test(app = node)]
async fn retention_archives_audit_periods_and_keeps_disposal_records_for_their_period(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let delivered = crate::transfers::create(&alice, &bob, 10).await;
    let id = delivered.transfer_id.to_string();
    let version = world.admin.get("/api/v1/admin/settings").await.json()["version"]
        .as_i64()
        .unwrap();
    let short = world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": version, "auditRetentionDays": 30}),
        )
        .await;
    short.expect(400);
    assert_eq!(short.code(), "invalid_audit_retention");
    world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": version, "disposalRetentionDays": 1095}),
        )
        .await
        .expect(400);
    let view = world.admin.get("/api/v1/admin/settings").await.json();
    assert_eq!(view["auditRetentionDays"], 1095);
    assert_eq!(view["disposalRetentionDays"], 1096);

    let now = app::services::support::now_ms();
    laravel::db::query!(
        "INSERT INTO disposal_records (subject_kind, transfer_id, method, objects, bytes, verified, result, created_at)
         VALUES ('transfer', 'tx-old', 'unlink', 1, 1, 1, 'ok', {now})"
    )
    .insert()
    .await
    .unwrap();
    laravel::db::query!("UPDATE transfers SET state = 'DELIVERED', terminal_at = {now} WHERE id = {id}")
        .update()
        .await
        .unwrap();
    laravel::db::query!(
        "INSERT INTO receipts (transfer_id, envelope_hash, recipient_device_id, key_version, receipt, received_at)
         VALUES ({id}, 'h', {bob.device_id}, 1, '{{}}', {now})"
    )
    .insert()
    .await
    .unwrap();
    assert!(
        laravel::db::query!("DELETE FROM disposal_records")
            .delete()
            .await
            .is_err(),
        "append-only without a permit"
    );
    assert!(
        laravel::db::query!("DELETE FROM receipts").delete().await.is_err(),
        "append-only without a permit"
    );
    assert!(
        laravel::db::query!("DELETE FROM audit_events WHERE seq = 1")
            .delete()
            .await
            .is_err(),
        "no period covers it"
    );

    // Within the period nothing moves.
    let kept = app::services::retention::enforce(now + 1000 * DAY_MS).await.unwrap();
    assert_eq!(kept, app::services::retention::RetentionReport::default());
    let before = laravel::db::query!("SELECT MAX(seq) FROM audit_events")
        .scalar::<i64>()
        .await
        .unwrap()
        .unwrap();

    let report = app::services::retention::enforce(now + 1096 * DAY_MS + 1)
        .await
        .unwrap();
    assert_eq!(report.audit_archived, Some((1, before)));
    assert_eq!(report.disposal_records_removed, 1);
    assert_eq!(report.receipts_removed, 1);
    // The transfer itself stays readable; its receipt is gone; the worker still runs cleanly.
    let seen = bob.client.get(&format!("/api/v1/transfers/{id}")).await;
    seen.expect(200);
    assert_eq!(seen.json()["state"], "DELIVERED");
    bob.client
        .get(&format!("/api/v1/transfers/{id}/receipt"))
        .await
        .expect(404);
    app::transfers::cleanup::run_once().await.unwrap();
    // A second pass right away closes no new period (at most one per day).
    let again = app::services::retention::enforce(now + 1096 * DAY_MS + 1)
        .await
        .unwrap();
    assert_eq!(again.audit_archived, None);
    let archive = app::services::support::data_dir()
        .join("audit-archive")
        .join(format!("period-{:012}-{before:012}.jsonl", 1));
    assert_eq!(
        std::fs::read_to_string(&archive).unwrap().lines().count() as i64,
        before
    );
    let first = laravel::db::query!("SELECT MIN(seq) FROM audit_events")
        .scalar::<i64>()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first, before + 1, "the close event and later rows stay");
    let verified = app::services::audit::verify(None).await.unwrap();
    assert!(verified.ok(), "{:?}", verified.problems);
    assert_eq!(verified.archived_to, Some(before));

    world.member("carol").await;
    app::services::audit::checkpoint().await.unwrap();
    assert!(app::services::audit::verify(None).await.unwrap().ok());
    // A forged period (wrong signature) breaks verification.
    laravel::db::query!(
        "INSERT INTO audit_periods (first_seq, last_seq, last_hash, archive_sha256, signature, key_id, closed_at)
         VALUES ({before} + 1, {before} + 2, 'x', 'y', 'AAAA', 'AAAA', 0)"
    )
    .insert()
    .await
    .unwrap();
    assert!(!app::services::audit::verify(None).await.unwrap().ok());
}

/// F-07: `audit:checkpoint --export-dir` refuses a missing target, writes atomically, checks
/// continuity of what is already there; `audit:verify --checkpoint-dir` checks every file.
#[laravel::test(app = node)]
async fn checkpoints_are_exported_off_node_and_verified_as_a_set(app: Application) {
    let world = World::new(&app).await;
    world.member("alice").await;
    let target = app::testing::fresh_dir();
    app.command(&format!("audit:checkpoint --export-dir {}", target.display()))
        .await
        .assert_failed();
    assert!(!target.exists(), "the target is never created");
    std::fs::create_dir_all(&target).unwrap();
    app.command(&format!("audit:checkpoint --export-dir {}", target.display()))
        .await
        .assert_successful();
    world.member("bob").await;
    app.command(&format!("audit:checkpoint --export-dir {}", target.display()))
        .await
        .assert_successful();
    let files: Vec<_> = std::fs::read_dir(&target).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(files.len(), 2);
    assert!(
        files.iter().all(|f| f.extension().unwrap() == "json"),
        "no temporary file left"
    );
    app.command(&format!("audit:verify --checkpoint-dir {}", target.display()))
        .await
        .assert_successful();

    // A foreign or altered checkpoint in the target: export and verification refuse.
    let mut doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&files[0]).unwrap()).unwrap();
    doc["headHash"] = json!("AAAA");
    std::fs::write(target.join("000000000001.json"), doc.to_string()).unwrap();
    app.command(&format!("audit:verify --checkpoint-dir {}", target.display()))
        .await
        .assert_failed();
    app.command(&format!("audit:checkpoint --export-dir {}", target.display()))
        .await
        .assert_failed();
    std::fs::write(target.join("000000000001.json"), "{not json").unwrap();
    app.command(&format!("audit:verify --checkpoint-dir {}", target.display()))
        .await
        .assert_failed();
}

async fn settings_patch(world: &World, body: serde_json::Value) {
    let version = world.admin.get("/api/v1/admin/settings").await.json()["version"]
        .as_i64()
        .unwrap();
    let mut body = body;
    body["expectedVersion"] = json!(version);
    world.admin.patch("/api/v1/admin/settings", body).await.expect(200);
}

/// F-14: `directory_scope = same_group` hides and refuses recipients outside the sender's
/// group on every path (directory, new transfer, conversation), not only in the listing.
#[laravel::test(app = node)]
async fn same_group_scope_refuses_recipients_outside_the_group(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let carol = world.member("carol").await;
    assert_eq!(
        alice
            .client
            .get("/api/v1/directory")
            .await
            .json()
            .as_array()
            .unwrap()
            .len(),
        2,
        "default scope: all"
    );
    let bad = world.admin.get("/api/v1/admin/settings").await.json()["version"]
        .as_i64()
        .unwrap();
    world
        .admin
        .patch(
            "/api/v1/admin/settings",
            json!({"expectedVersion": bad, "directoryScope": "everyone"}),
        )
        .await
        .expect(400);
    settings_patch(&world, json!({"directoryScope": "same_group"})).await;

    // No group yet: nobody is reachable.
    assert!(
        alice
            .client
            .get("/api/v1/directory")
            .await
            .json()
            .as_array()
            .unwrap()
            .is_empty()
    );
    let refused = alice
        .client
        .post(
            "/api/v1/transfers",
            json!({"recipientDeviceId": bob.device_id, "sizeBytes": 10, "recipientKeyVersion": 1}),
        )
        .await;
    refused.expect(404);
    alice
        .client
        .post(
            "/api/v1/conversations",
            json!({"kind": "DIRECT", "memberUserIds": [bob.user_id]}),
        )
        .await
        .expect(404);
    alice
        .client
        .get(&format!("/api/v1/devices/{}/keys/1", bob.device_id))
        .await
        .expect(404);

    for (member, group) in [(&alice, "Muhasebe"), (&bob, "muhasebe"), (&carol, "hukuk")] {
        world
            .admin
            .patch(
                &format!("/api/v1/admin/users/{}", member.user_id),
                json!({"directoryGroup": group}),
            )
            .await
            .expect(200);
    }
    let alice = crate::support::Member {
        client: world.node.client(Some(&alice.identity)).login("alice").await,
        ..alice
    };
    let listed = alice.client.get("/api/v1/directory").await.json();
    let ids: Vec<_> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["deviceId"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, vec![bob.device_id.clone()]);
    crate::transfers::create(&alice, &bob, 10).await;
    alice
        .client
        .post(
            "/api/v1/transfers",
            json!({"recipientDeviceId": carol.device_id, "sizeBytes": 10, "recipientKeyVersion": 1}),
        )
        .await
        .expect(404);
    alice
        .client
        .post(
            "/api/v1/conversations",
            json!({"kind": "DIRECT", "memberUserIds": [carol.user_id]}),
        )
        .await
        .expect(404);
    alice
        .client
        .get(&format!("/api/v1/devices/{}/keys/1", carol.device_id))
        .await
        .expect(404);
    alice
        .client
        .get(&format!("/api/v1/devices/{}/keys/1", bob.device_id))
        .await
        .expect(200);
    // Bob moves to another group: the existing transfer keeps his key verifiable for alice.
    world
        .admin
        .patch(
            &format!("/api/v1/admin/users/{}", bob.user_id),
            json!({"directoryGroup": "hukuk"}),
        )
        .await
        .expect(200);
    alice
        .client
        .get(&format!("/api/v1/devices/{}/keys/1", bob.device_id))
        .await
        .expect(200);
    assert!(
        alice
            .client
            .get("/api/v1/directory")
            .await
            .json()
            .as_array()
            .unwrap()
            .is_empty()
    );
}

/// F-15: keyset pages on /transfers, /admin/users and /admin/devices; filters before the
/// limit; requests without paging keep the bare array.
#[laravel::test(app = node)]
async fn list_endpoints_page_with_cursor_and_keep_the_bare_array(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    for _ in 0..3 {
        crate::transfers::create(&alice, &bob, 10).await;
    }
    assert_eq!(
        alice
            .client
            .get("/api/v1/transfers")
            .await
            .json()
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let first = alice.client.get("/api/v1/transfers?limit=2").await.json();
    assert_eq!(first["items"].as_array().unwrap().len(), 2);
    let cursor = first["nextCursor"].as_str().unwrap().to_string();
    let second = alice
        .client
        .get(&format!("/api/v1/transfers?limit=2&cursor={cursor}"))
        .await
        .json();
    assert_eq!(second["items"].as_array().unwrap().len(), 1);
    assert!(second["nextCursor"].is_null());
    let mut seen: Vec<_> = first["items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second["items"].as_array().unwrap())
        .map(|t| t["transferId"].clone())
        .collect();
    seen.dedup();
    assert_eq!(seen.len(), 3);
    let incoming = alice
        .client
        .get("/api/v1/transfers?direction=incoming&limit=1")
        .await
        .json();
    assert!(incoming["items"].as_array().unwrap().is_empty() && incoming["nextCursor"].is_null());
    assert_eq!(
        bob.client
            .get("/api/v1/transfers?direction=incoming&limit=5")
            .await
            .json()["items"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    alice.client.get("/api/v1/transfers?cursor=garbage").await.expect(400);

    assert_eq!(
        world
            .admin
            .get("/api/v1/admin/users")
            .await
            .json()
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let users = world.admin.get("/api/v1/admin/users?limit=2").await.json();
    assert_eq!(users["items"].as_array().unwrap().len(), 2);
    let rest = world
        .admin
        .get(&format!(
            "/api/v1/admin/users?limit=2&cursor={}",
            users["nextCursor"].as_str().unwrap()
        ))
        .await
        .json();
    assert_eq!(rest["items"].as_array().unwrap().len(), 1);
    let devices = world.admin.get("/api/v1/admin/devices?limit=1").await.json();
    assert_eq!(devices["items"].as_array().unwrap().len(), 1);
    let more = world
        .admin
        .get(&format!(
            "/api/v1/admin/devices?limit=1&cursor={}",
            devices["nextCursor"].as_str().unwrap()
        ))
        .await
        .json();
    assert_eq!(more["items"].as_array().unwrap().len(), 1);
    assert_ne!(more["items"][0]["id"], devices["items"][0]["id"]);
    assert!(more["nextCursor"].is_null());
}

/// F-17 (negative): locking a user fails their open transfers with USER_LOCKED and ends the
/// session; the locked account can neither continue nor log in.
#[laravel::test(app = node)]
async fn locking_a_user_fails_their_open_transfers(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let t = crate::transfers::create(&alice, &bob, 10).await;
    world
        .admin
        .patch(
            &format!("/api/v1/admin/users/{}", alice.user_id),
            json!({"status": "LOCKED"}),
        )
        .await
        .expect(200);
    let seen = bob
        .client
        .get(&format!("/api/v1/transfers/{}", t.transfer_id))
        .await
        .json();
    assert_eq!(seen["state"], "FAILED");
    assert_eq!(seen["reason"], "USER_LOCKED");
    alice
        .client
        .get(&format!("/api/v1/transfers/{}", t.transfer_id))
        .await
        .expect(401);
    let again = world
        .node
        .client(Some(&alice.identity))
        .post(
            "/api/v1/auth/login",
            json!({"username": "alice", "password": crate::support::PASSWORD}),
        )
        .await;
    assert!(
        again.status == 401 || again.status == 403 || again.status == 423,
        "locked login refused: {}",
        again.status
    );
    alice
        .client
        .post(
            "/api/v1/transfers",
            json!({"recipientDeviceId": bob.device_id, "sizeBytes": 10, "recipientKeyVersion": 1}),
        )
        .await
        .expect(401);
}

/// F-18: at most eight signaling sockets per user; the ninth upgrade is refused with 429.
#[laravel::test(app = node)]
async fn websocket_connections_are_limited_per_user(app: Application) {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let mut open = Vec::new();
    for _ in 0..app::signaling::MAX_CONNECTIONS_PER_USER {
        open.push(crate::transfers::ws_connect(&world.node, &alice).await);
    }
    let tls = alice.client.connect().await.unwrap();
    let mut request = "wss://localhost/api/v1/ws".into_client_request().unwrap();
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {}", alice.client.token.as_deref().unwrap())
            .parse()
            .unwrap(),
    );
    match tokio_tungstenite::client_async(request, tls).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => assert_eq!(response.status(), 429),
        other => panic!("ninth socket must be refused: {:?}", other.map(|_| ())),
    }
    drop(open.pop());
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let _again = crate::transfers::ws_connect(&world.node, &alice).await;
}

/// F-19: the API grants no cross-origin access (no CORS headers, preflight or simple request).
#[laravel::test(app = node)]
async fn the_api_answers_no_cross_origin_request(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let token = format!("Bearer {}", alice.client.token.as_deref().unwrap());
    let _ = token;
    let simple = alice
        .client
        .send("GET", "/api/v1/me", &[("origin", "https://evil.example")], Vec::new())
        .await;
    simple.expect(200);
    let preflight = alice
        .client
        .send(
            "OPTIONS",
            "/api/v1/me",
            &[
                ("origin", "https://evil.example"),
                ("access-control-request-method", "GET"),
            ],
            Vec::new(),
        )
        .await;
    for response in [&simple, &preflight] {
        assert!(
            response.headers.get("access-control-allow-origin").is_none(),
            "{:?}",
            response.headers
        );
    }
}

/// F-21: `.env` stays out of the repository and the example names no external service and
/// every GUIDE_* variable the edge reads.
#[test]
fn env_files_stay_local_and_the_example_is_current() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let ignore = std::fs::read_to_string(root.join(".gitignore")).unwrap();
    assert!(ignore.lines().any(|l| l.trim() == ".env"), ".env must be ignored");
    assert!(
        !ignore.lines().any(|l| l.trim() == "!.env"),
        ".env must not be re-included"
    );
    let example = std::fs::read_to_string(root.join(".env.example")).unwrap();
    let keys: Vec<&str> = example
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim()))
        .collect();
    for prefix in [
        "REVERB_", "VITE_", "RESEND_", "TELNYX_", "SLACK_", "AWS_", "SQS_", "OTEL_", "REDIS_", "INERTIA_",
    ] {
        assert!(
            !keys.iter().any(|k| k.starts_with(prefix)),
            "external service key {prefix}* in .env.example"
        );
    }
    assert!(!example.contains("sentry"), "no external telemetry endpoint");
    let config = std::fs::read_to_string(root.join("src/config/guide.rs")).unwrap();
    for name in config
        .split("#[env(\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
    {
        assert!(keys.contains(&name), "{name} missing from .env.example");
    }
}

/// 1095 days miss a day of three years with a 29 February: the migration raises the stored value,
/// and only that one.
#[laravel::test(app = node)]
async fn the_disposal_period_of_an_older_node_becomes_1096_days(app: Application) {
    let _world = World::new(&app).await;
    for sql in [
        "DROP INDEX leases_transfer",
        "DROP INDEX leases_active_expiry",
        "DROP INDEX idempotency_transfer",
        "DROP INDEX outbox_transfer",
        "DROP INDEX reservations_open",
        "DROP INDEX messages_expiry",
        "DROP INDEX messages_sender_pending",
        "DROP INDEX refresh_tokens_session",
        "DROP INDEX disposal_records_created",
        "DROP INDEX receipts_received",
        "DROP TABLE purge_counts",
        "UPDATE settings SET disposal_retention_days = 1095",
        "DELETE FROM migrations WHERE migration = '2026_12_28_001000_cleanup_indexes'",
    ] {
        laravel::db::default_connection()
            .unwrap()
            .query(sql)
            .statement()
            .await
            .unwrap();
    }
    crate::support::migrate(&app).await;
    let settings = app::services::settings::current().await.unwrap();
    assert_eq!(settings.disposal_retention_days, 1096);
    assert_eq!(settings.audit_retention_days, 1095);
    assert_eq!(settings.version, 1, "no administrator changed it");
}

/// A period close that stopped before its deletion (older versions deleted in a second step) heals:
/// the rows the period covers go, and the next period continues the chain.
#[laravel::test(app = node)]
async fn a_half_closed_audit_period_is_completed(app: Application) {
    let world = World::new(&app).await;
    let now = app::services::support::now_ms();
    laravel::db::query!("CREATE TABLE before_close AS SELECT * FROM audit_events")
        .statement()
        .await
        .unwrap();
    let (first, last) = app::services::audit::close_period(now + 2 * DAY_MS)
        .await
        .unwrap()
        .unwrap();
    laravel::db::query!("INSERT INTO audit_events SELECT * FROM before_close")
        .insert()
        .await
        .unwrap();
    let half = app::services::audit::verify(None).await.unwrap();
    assert!(half.ok(), "{:?}", half.problems);
    assert_eq!(first, 1);

    world.member("alice").await;
    let next = app::services::audit::close_period(now + 4 * DAY_MS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(next.0, last + 1, "the second period follows the first");
    let report = app::services::audit::verify(None).await.unwrap();
    assert!(report.ok(), "{:?}", report.problems);
    let covered = laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE seq <= {next.1}")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(covered, Some(0));
}

/// `serve` and `audit:checkpoint` sign at the same time from two processes while events arrive:
/// the stored checkpoints never go back, none is stored twice.
#[laravel::test(app = node)]
async fn concurrent_checkpoints_keep_their_order(app: Application) {
    let _world = World::new(&app).await;
    let other = app::testing::node_in(&app::services::support::data_dir());
    let work = async || {
        for round in 0..60 {
            app::services::support::tx(async |_| {
                app::services::audit::append(app::services::audit::Event::new("test.event")).await?;
                Ok(())
            })
            .await
            .unwrap();
            if round % 2 == 0 {
                app::services::audit::checkpoint().await.unwrap();
            }
        }
    };
    tokio::join!(work(), other.scope(work));
    let report = app::services::audit::verify(None).await.unwrap();
    assert!(report.ok(), "{:?}", report.problems);
    app::services::audit::checkpoint().await.unwrap();
    let stored = async || {
        laravel::db::query!("SELECT COUNT(*) FROM checkpoints")
            .scalar::<i64>()
            .await
            .unwrap()
    };
    let before = stored().await;
    app::services::audit::checkpoint().await.unwrap();
    assert_eq!(stored().await, before, "an unchanged head keeps its checkpoint");
}

/// The clock was ahead when one record was written: the due records after it still go, as the
/// retention period promises.
#[laravel::test(app = node)]
async fn a_record_from_the_future_does_not_stop_the_purge(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    let now = app::services::support::now_ms();
    let (ahead, due) = (now + 3650 * DAY_MS, now - 2000 * DAY_MS);
    for (at, id) in [(ahead, "ileri"), (due, "eski"), (now, "yeni")] {
        laravel::db::query!(
            "INSERT INTO disposal_records (subject_kind, message_id, method, objects, bytes, verified, result, created_at)
             VALUES ('message', {id}, 'm', 1, 1, 1, 'DONE', {at})"
        )
        .insert()
        .await
        .unwrap();
        let transfer = crate::transfers::create(&alice, &bob, 10).await.transfer_id.to_string();
        laravel::db::query!(
            "INSERT INTO receipts (transfer_id, envelope_hash, recipient_device_id, key_version, receipt, received_at)
             VALUES ({transfer}, {id}, 'd', 1, '{{}}', {at})"
        )
        .insert()
        .await
        .unwrap();
    }
    let report = app::services::retention::enforce(now).await.unwrap();
    assert_eq!((report.disposal_records_removed, report.receipts_removed), (1, 1));
    let left = laravel::db::query!("SELECT message_id FROM disposal_records ORDER BY id")
        .select_as::<String>()
        .await
        .unwrap();
    assert_eq!(left, ["ileri", "yeni"]);
    let left = laravel::db::query!("SELECT envelope_hash FROM receipts ORDER BY rowid")
        .select_as::<String>()
        .await
        .unwrap();
    assert_eq!(left, ["ileri", "yeni"]);
}

async fn append_events(count: usize) {
    app::services::support::tx(async |_| {
        for _ in 0..count {
            app::services::audit::append(app::services::audit::Event::new("test.event")).await?;
        }
        Ok(())
    })
    .await
    .unwrap();
}

/// Rows missing inside the log: signing a period over them would hide the gap for good.
#[laravel::test(app = node)]
async fn a_period_is_not_closed_over_a_gap(app: Application) {
    let _world = World::new(&app).await;
    append_events(10).await;
    laravel::db::query!("DROP TRIGGER audit_events_no_delete")
        .statement()
        .await
        .unwrap();
    laravel::db::query!("DELETE FROM audit_events WHERE seq = 5")
        .delete()
        .await
        .unwrap();
    let now = app::services::support::now_ms();
    let closed = app::services::audit::close_period(now + 2 * DAY_MS).await.unwrap();
    assert_eq!(closed, None);
    let report = app::services::audit::verify(None).await.unwrap();
    assert!(
        report.problems.iter().any(|p| p.starts_with("sequence gap")),
        "{:?}",
        report.problems
    );
}

/// `guide:cleanup` beside `serve`: both close the same period, one a little later. The archive is the
/// only copy of the deleted rows, so the later one must never write over it.
#[laravel::test(app = node)]
async fn two_processes_closing_one_period_keep_its_archive(app: Application) {
    let _world = World::new(&app).await;
    let dir = app::services::support::data_dir();
    let other = app::testing::node_in(&dir);
    for round in 0..40u64 {
        append_events(100).await;
        // The period ends a day before the present, as in production: both see the same last row.
        let days = 3 * (round as i64 + 1);
        app.travel(days.days());
        other.travel(days.days());
        let cutoff = app::services::support::now_ms() - DAY_MS;
        let later = other.scope(async || {
            tokio::time::sleep(std::time::Duration::from_micros(round * 500)).await;
            app::services::audit::close_period(cutoff).await
        });
        let (a, b) = tokio::join!(app::services::audit::close_period(cutoff), later);
        a.unwrap();
        b.unwrap();
        let periods = laravel::db::query!("SELECT first_seq, last_seq, archive_sha256 FROM audit_periods")
            .select()
            .await
            .unwrap();
        for row in periods {
            let (first, last): (i64, i64) = (row.try_get("first_seq").unwrap(), row.try_get("last_seq").unwrap());
            let file = dir
                .join("audit-archive")
                .join(format!("period-{first:012}-{last:012}.jsonl"));
            let archive = std::fs::read(file).unwrap();
            assert_eq!(
                app::services::support::sha256_b64(&archive),
                row.try_get::<String>("archive_sha256").unwrap(),
                "round {round}: archive {first}..{last} holds {} bytes",
                archive.len()
            );
        }
    }
    app.travel_back();
    let periods = laravel::db::query!("SELECT COUNT(*) FROM audit_periods")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(periods, Some(40), "one period a round");
    let report = app::services::audit::verify(None).await.unwrap();
    assert!(report.ok(), "{:?}", report.problems);
}

/// A node of v0.1.1 with people, content and a closed account: the new migrations run on it, keep
/// its rows, and the first cleanup pass works.
#[laravel::test(app = node)]
async fn a_v0_1_1_database_migrates_with_its_data(app: Application) {
    let world = World::new(&app).await;
    let (alice, bob) = (world.member("alice").await, world.member("bob").await);
    crate::transfers::create(&alice, &bob, 10).await;
    laravel::db::query!(
        "DROP INDEX leases_transfer; DROP INDEX leases_active_expiry; DROP INDEX idempotency_transfer;
        DROP INDEX outbox_transfer; DROP INDEX reservations_open; DROP INDEX messages_expiry;
        DROP INDEX messages_sender_pending; DROP INDEX refresh_tokens_session;
        DROP INDEX disposal_records_created; DROP INDEX receipts_received; DROP TABLE purge_counts;
        ALTER TABLE users DROP COLUMN disabled_by; ALTER TABLE users DROP COLUMN admin_cert_not_after;
        ALTER TABLE device_certificates DROP COLUMN issuer_fingerprint;
        ALTER TABLE certificate_renewals DROP COLUMN chain_pem; ALTER TABLE login_failures DROP COLUMN refused;
        DELETE FROM migrations WHERE migration LIKE '2026_12_28_%';
        UPDATE settings SET disposal_retention_days = 1095;
        INSERT INTO login_failures (username, source_hash, failures, locked_until, updated_at) VALUES ('alice', 'eski', 5, 1, 1);
        UPDATE users SET status = 'DISABLED' WHERE username = 'bob';"
    )
    .unprepared()
    .await
    .unwrap();
    // An object left over would stop the migration that creates it.
    app.command("migrate --force").await.assert_successful();
    app::transfers::cleanup::run_once().await.unwrap();
    let row = laravel::db::query!(
        "SELECT (SELECT disposal_retention_days FROM settings) AS days,
                (SELECT COUNT(*) FROM users WHERE status = 'DISABLED' AND disabled_by IS NULL) AS closed,
                (SELECT COUNT(*) FROM transfers) AS transfers,
                (SELECT COUNT(*) FROM login_failures) AS failures"
    )
    .select_one()
    .await
    .unwrap()
    .unwrap();
    let get = |name: &str| row.try_get::<i64>(name).unwrap();
    assert_eq!(
        (get("days"), get("closed"), get("transfers"), get("failures")),
        (1096, 1, 1, 0)
    );
    alice.client.get("/api/v1/transfers").await.expect(200);
}

async fn count(sql: &'static str) -> i64 {
    laravel::db::default_connection()
        .unwrap()
        .query(sql)
        .scalar::<i64>()
        .await
        .unwrap()
        .unwrap()
}

/// Closing a period takes its rows out of every later verification, so a period that would not pass
/// one now stays open, and stays reported.
#[laravel::test(app = node)]
async fn a_corrupt_period_is_not_closed(app: Application) {
    let _world = World::new(&app).await;
    append_events(10).await;
    app::services::audit::checkpoint().await.unwrap();
    append_events(2).await;
    let good = app::services::audit::verify(None).await.unwrap();
    assert!(good.ok(), "{:?}", good.problems);
    laravel::db::query!("DROP TRIGGER audit_events_no_update")
        .statement()
        .await
        .unwrap();
    laravel::db::query!("CREATE TABLE intact AS SELECT * FROM audit_events")
        .statement()
        .await
        .unwrap();
    let cutoff = app::services::support::now_ms() + 2 * DAY_MS;
    let refused = async |problem: &str| {
        let before = count("SELECT COUNT(*) FROM audit_events").await;
        assert_eq!(app::services::audit::close_period(cutoff).await.unwrap(), None);
        assert_eq!(count("SELECT COUNT(*) FROM audit_periods").await, 0);
        assert_eq!(
            count("SELECT COUNT(*) FROM audit_events").await,
            before,
            "no row goes, no event per attempt"
        );
        let report = app::services::audit::verify(None).await.unwrap();
        assert!(
            report.problems.iter().any(|p| p.contains(problem)),
            "{:?}",
            report.problems
        );
    };

    // One body changed.
    laravel::db::query!("UPDATE audit_events SET event = replace(event, '\"ok\"', '\"denied\"') WHERE seq = 5")
        .update()
        .await
        .unwrap();
    refused("seq 5: event modified").await;

    // Every hash after the change computed anew: only the signed checkpoint still knows.
    let rows = laravel::db::query!("SELECT seq, event FROM audit_events ORDER BY seq")
        .select()
        .await
        .unwrap();
    let mut prev = [0u8; 32];
    for row in rows {
        let (seq, event): (i64, String) = (row.try_get("seq").unwrap(), row.try_get("event").unwrap());
        let next = guide_crypto::audit_next_hash(&prev, &serde_json::from_str(&event).unwrap()).unwrap();
        let (before, hash) = (guide_crypto::b64(&prev), guide_crypto::b64(&next));
        laravel::db::query!("UPDATE audit_events SET prev_hash = {before}, hash = {hash} WHERE seq = {seq}")
            .update()
            .await
            .unwrap();
        prev = next;
    }
    refused("head hash differs").await;

    // Put right again, the period closes.
    laravel::db::query!(
        "UPDATE audit_events SET (event, prev_hash, hash) = (SELECT event, prev_hash, hash FROM intact WHERE intact.seq = audit_events.seq)"
    )
    .update()
    .await
    .unwrap();
    assert!(app::services::audit::close_period(cutoff).await.unwrap().is_some());
    let report = app::services::audit::verify(None).await.unwrap();
    assert!(report.ok(), "{:?}", report.problems);
}

/// Another process may be closing the same period, and after a restore the archive may hold a file
/// of the same name from the other history: neither is written over.
#[laravel::test(app = node)]
async fn an_archive_file_is_never_written_over(app: Application) {
    let _world = World::new(&app).await;
    append_events(10).await;
    let archive = app::services::support::data_dir().join("audit-archive");
    let last = count("SELECT COUNT(*) FROM audit_events").await;
    let file = archive.join(format!("period-{:012}-{last:012}.jsonl", 1));
    std::fs::create_dir_all(&archive).unwrap();
    std::fs::write(&file, "öteki geçmiş").unwrap();
    let cutoff = app::services::support::now_ms() + 2 * DAY_MS;
    let other = std::fs::File::create(app::services::support::data_dir().join("audit-archive.lock")).unwrap();
    other.lock().unwrap();
    let closed = app::services::audit::close_period(cutoff).await.unwrap();
    assert_eq!(closed, None, "another process is at it");
    assert_eq!(count("SELECT COUNT(*) FROM audit_events").await, last);
    drop(other);
    let closed = app::services::audit::close_period(cutoff).await.unwrap();
    assert_eq!(closed, Some((1, last)));
    let digest = laravel::db::query!("SELECT archive_sha256 FROM audit_periods")
        .scalar::<String>()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        app::services::support::sha256_b64(&std::fs::read(&file).unwrap()),
        digest
    );
    let kept = std::fs::read_dir(&archive)
        .unwrap()
        .any(|e| std::fs::read(e.unwrap().path()).unwrap() == "öteki geçmiş".as_bytes());
    assert!(kept, "the other file is kept under another name");
}
