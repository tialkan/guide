//! The TLS listener and `serve`: connection places, body and route time limits, start checks,
//! shutdown, and the panel refusals in the audit chain.

use std::time::{Duration, Instant};

use axum::body::Bytes;
use futures_util::{SinkExt, StreamExt};
use guide_contracts::{Route, TransferState};
use http_body_util::Empty;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use laravel::testing::prelude::*;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::Message;

use crate::support::{Client, EdgeProcess, Node, Pki, World, edge_command, migrate};
use crate::transfers::{create, next_of, plain, seal, show, ws_connect};

fn node() -> Application {
    app::testing::node()
}

fn outside_network() -> Application {
    app::testing::node_with(&app::testing::fresh_dir(), &[("GUIDE_ALLOWED_CIDRS", "10.0.0.0/8")])
}

fn few_anonymous() -> Application {
    app::testing::node_with(&app::testing::fresh_dir(), &[("GUIDE_MAX_ANONYMOUS_PER_IP", "4")])
}

type Held = SendRequest<Empty<Bytes>>;

/// A keep-alive connection that has answered one request, or `None` when the edge closed it.
async fn hold(client: &Client) -> Option<Held> {
    let tls = client.connect().await.ok()?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.ok()?;
    tokio::spawn(connection);
    ask(&mut sender).await.then_some(sender)
}

async fn ask(sender: &mut Held) -> bool {
    let request = hyper::Request::get("/api/v1/health/live")
        .header("host", "localhost")
        .body(Empty::new())
        .unwrap();
    match sender.send_request(request).await {
        Ok(response) => response.status() == 200 && sender.ready().await.is_ok(),
        Err(_) => false,
    }
}

/// Send `head` and the body pieces, one every `every`; the status and when it came. Pieces left
/// after the answer are not sent; when they run out, the client goes silent.
async fn trickle(client: &Client, head: String, pieces: Vec<Vec<u8>>, every: Duration) -> (u16, Duration) {
    let started = Instant::now();
    let (mut read, mut write) = tokio::io::split(client.connect().await.unwrap());
    write.write_all(head.as_bytes()).await.unwrap();
    let send = async {
        for piece in pieces {
            tokio::time::sleep(every).await;
            if write.write_all(&piece).await.is_err() {
                break;
            }
        }
        std::future::pending::<()>().await;
    };
    let answer = async {
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            line.push(read.read_u8().await.expect("an answer before the end"));
        }
        String::from_utf8(line).unwrap()
    };
    let line = tokio::select! {
        line = tokio::time::timeout(Duration::from_secs(90), answer) => line.expect("an answer in time"),
        () = send => unreachable!(),
    };
    (line.split(' ').nth(1).unwrap().parse().unwrap(), started.elapsed())
}

/// The descriptor limit of a test run is often 256; this file opens more sockets than that.
fn many_sockets() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain calls with a valid pointer to a local value.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        limit.rlim_cur = limit.rlim_cur.max(4096.min(limit.rlim_max));
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
    }
}

/// 512 silent TCP connections from one address used to take every place for the length of the
/// handshake timeout. The pool rule for two addresses is a unit test in `src/edge.rs`: macOS has
/// only one loopback IPv4 address, and here the device even shares the attacker's.
#[laravel::test(app = node)]
async fn silent_connections_do_not_keep_devices_out(app: Application) {
    many_sockets();
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let mut silent = Vec::new();
    for _ in 0..512 {
        silent.push(tokio::net::TcpStream::connect(world.node.addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let started = Instant::now();
    alice.client.get("/api/v1/me").await.expect(200);
    let took = started.elapsed();
    // Well under the 10 s handshake timeout, with room for a loaded test machine.
    assert!(took < Duration::from_secs(5), "answered after {took:?}");
    drop(silent);
}

/// Without a certificate an address holds few connections. Devices with one are not counted by
/// address (an institution behind NAT), only per certificate.
#[laravel::test(app = few_anonymous)]
async fn the_address_limit_applies_only_without_a_certificate(app: Application) {
    many_sockets();
    migrate(&app).await;
    let pki = Pki::new();
    let node = Node::start(&app, &pki).await;
    let anonymous = node.client(None);
    let mut held = Vec::new();
    for n in 0..4 {
        held.push(hold(&anonymous).await.unwrap_or_else(|| panic!("anonymous {n}")));
    }
    assert!(hold(&anonymous).await.is_none(), "the fifth is closed");

    let mut devices = Vec::new();
    for n in 0..40 {
        let device = node.client(Some(&pki.identity(&format!("laptop-{n}"))));
        devices.push(hold(&device).await.unwrap_or_else(|| panic!("device {n}")));
    }
    for sender in &mut devices {
        assert!(ask(sender).await, "still open");
    }

    let greedy = node.client(Some(&pki.identity("greedy")));
    let mut own = Vec::new();
    while let Some(sender) = hold(&greedy).await {
        own.push(sender);
        assert!(own.len() < 100, "no limit per certificate");
    }
    assert_eq!(own.len(), 32);
    assert!(
        hold(&node.client(Some(&pki.identity("last")))).await.is_some(),
        "one greedy device does not affect another"
    );
}

/// Steady small requests do not keep a connection without a certificate open for ever.
#[laravel::test(app = node)]
async fn a_connection_without_a_certificate_is_short_lived(app: Application) {
    app::testing::set_limits(app::testing::Limits {
        anonymous_life: Some(Duration::from_secs(2)),
        ..Default::default()
    });
    migrate(&app).await;
    let pki = Pki::new();
    let node = Node::start(&app, &pki).await;
    let mut device = hold(&node.client(Some(&pki.identity("laptop")))).await.unwrap();
    let mut anonymous = hold(&node.client(None)).await.unwrap();
    let started = Instant::now();
    while ask(&mut anonymous).await {
        assert!(started.elapsed() < Duration::from_secs(20), "still open");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ask(&mut device).await, "a device keeps its connection");
}

/// GUIDE_ALLOWED_CIDRS closes an outside address before TLS. The audit chain still learns of it,
/// once a minute at most and without the address.
#[laravel::test(app = outside_network)]
async fn an_outside_address_is_closed_before_tls(app: Application) {
    migrate(&app).await;
    let pki = Pki::new();
    let node = Node::start(&app, &pki).await;
    let device = node.client(Some(&pki.identity("laptop")));
    for _ in 0..3 {
        assert!(device.connect().await.is_err());
    }
    let mut events = Vec::new();
    for _ in 0..100 {
        events = laravel::db::query!("SELECT event FROM audit_events WHERE type = 'access.denied'")
            .select_as::<String>()
            .await
            .unwrap();
        if !events.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].contains("403:address_not_allowed") && !events[0].contains("127.0.0.1"));
}

/// A half-sent form is not awaited before routing, and where the body is read outside the route
/// timeout (the panel's CSRF check) the gap limit ends it.
#[laravel::test(app = node)]
async fn a_half_sent_form_does_not_hold_a_connection(app: Application) {
    app::testing::set_limits(app::testing::Limits {
        body_gap: Some(Duration::from_secs(1)),
        ..Default::default()
    });
    let world = World::new(&app).await;
    let half = |path: &str| {
        format!(
            "POST {path} HTTP/1.1\r\nhost: localhost\r\norigin: https://localhost\r\n\
             content-type: application/x-www-form-urlencoded\r\ncontent-length: 2000\r\n\r\n_token=x"
        )
    };
    let anonymous = world.node.client(None);
    let (status, _) = trickle(&anonymous, half("/assets/x"), vec![], Duration::ZERO).await;
    assert_eq!(status, 405, "routed without the body");
    let admin = world.node.client(Some(&world.admin_identity));
    let (status, took) = trickle(&admin, half("/admin/login"), vec![], Duration::ZERO).await;
    assert_eq!(status, 400);
    assert!((1..15).contains(&took.as_secs()), "{took:?}");
}

/// The framework's method override is off: a POST stays a POST.
#[laravel::test(app = node)]
async fn a_header_cannot_turn_a_post_into_a_delete(app: Application) {
    let world = World::new(&app).await;
    let monitor = world.pki.identity("monitor");
    let key = world
        .admin
        .post(
            "/api/v1/admin/service-keys",
            json!({"name": "izleme", "certFingerprint": monitor.fingerprint, "ttlDays": 30}),
        )
        .await;
    key.expect(201);
    let path = format!("/api/v1/admin/service-keys/{}", key.json()["id"].as_str().unwrap());
    world
        .admin
        .send("POST", &path, &[("x-http-method-override", "DELETE")], Vec::new())
        .await
        .expect(405);
    let live = laravel::db::query!("SELECT COUNT(*) FROM service_keys WHERE revoked_at IS NULL")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(live, Some(1));
    world.admin.send("DELETE", &path, &[], Vec::new()).await.expect(204);
}

/// A chunk on a slow line (40 s) arrives; every other route keeps the framework's 30 s.
#[laravel::test(app = node)]
async fn a_slow_chunk_upload_outlives_the_default_route_limit(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let t = create(&alice, &bob, 104).await;
    let sealed = seal(&t, &alice, &bob, &plain(104));
    let id = t.transfer_id;
    alice
        .client
        .put_json(&format!("/api/v1/transfers/{id}/envelope"), &sealed.envelope)
        .await
        .expect(200);
    let head = |line: String, length: usize| {
        format!(
            "{line} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {}\r\ncontent-type: application/json\r\n\
             content-length: {length}\r\n\r\n",
            alice.client.token.as_deref().unwrap()
        )
    };
    let chunk = &sealed.chunks[0];
    let pieces: Vec<Vec<u8>> = chunk.chunks(chunk.len().div_ceil(40)).map(<[u8]>::to_vec).collect();
    let every = Duration::from_secs(40) / pieces.len() as u32;
    let (slow, other) = tokio::join!(
        trickle(
            &alice.client,
            head(format!("PUT /api/v1/transfers/{id}/chunks/1"), chunk.len()),
            pieces,
            every,
        ),
        trickle(
            &alice.client,
            head("POST /api/v1/transfers".into(), 1000),
            vec![vec![b' ']; 60],
            Duration::from_secs(1),
        )
    );
    assert_eq!(slow.0, 201, "after {:?}", slow.1);
    assert!(slow.1 >= Duration::from_secs(39), "{:?}", slow.1);
    assert_eq!(other.0, 503);
    assert!(other.1 < Duration::from_secs(39), "{:?}", other.1);
}

/// The tick that applies the route limits can be late. A signaling message applies them itself:
/// it is refused, and the transfer moves to the edge path.
#[laravel::test(app = node)]
async fn signaling_applies_expired_route_timers_before_relaying(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let bob = world.member("bob").await;
    let carol = world.member("carol").await;
    let ready = json!({"v": 1, "eventId": uuid::Uuid::new_v4(), "type": "presence.ready", "payload": {}}).to_string();
    let mut sockets = Vec::new();
    for member in [&alice, &bob, &carol] {
        let mut ws = ws_connect(&world.node, member).await;
        ws.send(Message::Text(ready.clone().into())).await.unwrap();
        sockets.push(ws);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let [alice_ws, bob_ws, carol_ws] = &mut sockets[..] else {
        unreachable!()
    };
    app.freeze_time();
    for (direct, wait, reason) in [(false, 10, "CONNECT_FAILED"), (true, 15, "PROGRESS_TIMEOUT")] {
        let t = create(&alice, &bob, 1000).await;
        let sealed = seal(&t, &alice, &bob, &plain(1000));
        let id = t.transfer_id;
        let path = |end: &str| format!("/api/v1/transfers/{id}/{end}");
        let pinned = alice.client.put_json(&path("envelope"), &sealed.envelope).await;
        pinned.expect(200);
        let version = pinned.json()["version"].clone();
        if direct {
            let body = json!({"kind": "direct", "expectedVersion": version});
            alice.client.post(&path("lease"), body).await.expect(200);
            let body = json!({"expectedVersion": version, "reason": "DIRECT_READY"});
            alice.client.post(&path("route"), body).await.expect(200);
        }
        let offer = json!({"v": 1, "eventId": uuid::Uuid::new_v4(), "type": "rtc.offer", "transferId": id,
            "payload": {"negotiationId": uuid::Uuid::new_v4(), "data": "sdp"}})
        .to_string();
        alice_ws.send(Message::Text(offer.clone().into())).await.unwrap();
        next_of(bob_ws, "rtc.offer").await;
        // Someone outside the transfer learns nothing about it and moves nothing.
        app.travel((wait as i64).seconds());
        carol_ws.send(Message::Text(offer.clone().into())).await.unwrap();
        assert_eq!(next_of(carol_ws, "error").await["payload"]["code"], "not_found");
        let text = id.to_string();
        let state = || laravel::db::query!("SELECT state FROM transfers WHERE id = {text}").scalar::<String>();
        let before = if direct { "DIRECT" } else { "NEGOTIATING" };
        assert_eq!(state().await.unwrap().as_deref(), Some(before));

        alice_ws.send(Message::Text(offer.into())).await.unwrap();
        assert_eq!(next_of(alice_ws, "error").await["payload"]["code"], "stale_negotiation");
        assert_eq!(state().await.unwrap().as_deref(), Some("UPLOADING"));
        let after = show(&alice, id).await;
        assert_eq!(
            (after.state, after.route, after.reason.as_deref()),
            (TransferState::Uploading, Route::Tcp, Some(reason))
        );
    }
    app.travel_back();
}

/// A planned restart is not the end of the session: SIGTERM sends Close 1001 and no
/// `session.revoked`, which v0.1.1 clients answer by asking for the password. A real revocation
/// still sends it. The process also starts on a schema newer than its own (package rollback).
#[laravel::test(app = node)]
async fn a_restart_closes_sockets_without_revoking_sessions(app: Application) {
    let world = World::new(&app).await;
    let mut alice = world.member("alice").await;
    let mut bob = world.member("bob").await;
    laravel::db::query!(
        "INSERT INTO migrations (migration, batch) VALUES ('2099_01_01_000000_from_a_newer_package', 9)"
    )
    .insert()
    .await
    .unwrap();
    let mut edge = EdgeProcess::start(&world.pki).await;
    edge.move_here(&mut alice);
    edge.move_here(&mut bob);
    let mut alice_ws = ws_connect(&world.node, &alice).await;
    let mut bob_ws = ws_connect(&world.node, &bob).await;

    bob.client.post("/api/v1/auth/logout", json!({})).await;
    next_of(&mut bob_ws, "session.revoked").await;

    edge.terminate();
    let mut kinds = Vec::new();
    let close = loop {
        match tokio::time::timeout(Duration::from_secs(10), alice_ws.next())
            .await
            .expect("a close frame in time")
        {
            Some(Ok(Message::Text(text))) => kinds.push(text.to_string()),
            Some(Ok(Message::Close(frame))) => break frame.expect("a close code"),
            Some(Ok(_)) => {}
            other => panic!("no close frame: {other:?}, {kinds:?}"),
        }
    };
    assert_eq!(u16::from(close.code), 1001);
    assert!(kinds.iter().all(|k| !k.contains("session.revoked")), "{kinds:?}");
    assert!(edge.wait().await.success());

    // The session is alive on the next start (here: the node still running on the same data).
    alice.client.addr = world.node.addr;
    alice.client.get("/api/v1/me").await.expect(200);
}

/// `serve` stops with exit code 1 and names the problem.
#[laravel::test(app = node)]
async fn serve_refuses_an_unfinished_schema_and_unsafe_settings(app: Application) {
    migrate(&app).await;
    let dir = app::services::support::data_dir();
    let key = format!("base64:{}=", "A".repeat(43));
    let serve = |envs: &[(&str, &str)]| {
        let out = edge_command(&dir, envs, &["serve", "--listen", "127.0.0.1:0"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{envs:?}");
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr)
    };
    let debug = ("APP_DEBUG", "true");
    let expect = |envs: &[(&str, &str)], text: &str| {
        let out = serve(envs);
        assert!(out.contains(text), "{envs:?}: {out}");
        assert!(!out.contains(&"A".repeat(43)), "the key is never printed");
    };
    for env in ["Production", "production", "staging"] {
        expect(&[("APP_ENV", env), ("APP_KEY", &key), debug], "APP_DEBUG=true");
        expect(&[("APP_ENV", env)], "APP_KEY boş ya da geçersiz");
        expect(
            &[("APP_ENV", env), ("APP_KEY", "base64:kisa")],
            "APP_KEY boş ya da geçersiz",
        );
        expect(&[("APP_ENV", env), ("APP_KEY", &key)], "GUIDE_AUDIT_KEY");
    }
    // Development is not held to either; the next missing thing is the certificate.
    expect(&[debug], "pki:init");

    let removed = laravel::db::query!("DELETE FROM migrations WHERE migration LIKE '%_000800_%'")
        .delete()
        .await
        .unwrap();
    assert_eq!(removed, 1);
    expect(&[], "migrate --force");
    expect(&[], "2026_12_23_000800_transfer_user_index_and_disposal_evidence");

    // A database nobody has migrated.
    let fresh = app::testing::fresh_dir();
    let out = edge_command(&fresh, &[], &["serve", "--listen", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("migrate --force"), "{text}");
}

/// Knocking on the panel leaves a trace: certificate, origin and CSRF refusals are in the chain.
#[laravel::test(app = node)]
async fn refused_panel_requests_are_audited(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    let admin = world.node.client(Some(&world.admin_identity));
    let form = ("content-type", "application/x-www-form-urlencoded");
    world.node.client(None).get("/admin").await.expect(403);
    alice.client.get("/admin/users").await.expect(403);
    admin
        .send("POST", "/admin/login", &[form], Vec::new())
        .await
        .expect(403);
    let origin = ("origin", "https://localhost");
    admin
        .send("POST", "/admin/login", &[form, origin], b"_token=x".to_vec())
        .await
        .expect(403);
    let events = laravel::db::query!("SELECT event FROM audit_events WHERE type = 'access.denied' ORDER BY seq")
        .select_as::<String>()
        .await
        .unwrap();
    for reason in [
        "403:panel_certificate\"",
        "403:panel_certificate_unknown",
        "403:panel_origin",
        "403:panel_csrf",
    ] {
        assert_eq!(
            events.iter().filter(|e| e.contains(reason)).count(),
            1,
            "{reason}: {events:?}"
        );
    }
    assert!(events.iter().all(|e| !e.contains("127.0.0.1")), "no raw address");
}
