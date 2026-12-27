//! A5 admin panel over the real TLS listener: certificate gate, cookie session, CSRF + Origin,
//! screens and security headers (4.1.2, 4.1.6, section 8, T02/T10, F-23).

use std::collections::BTreeMap;

use axum::body::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use laravel::testing::prelude::*;

use crate::support::{Client, Identity, PASSWORD, World};

fn node() -> Application {
    app::testing::node()
}

const ORIGIN: &str = "https://localhost";

struct Page {
    status: u16,
    headers: hyper::HeaderMap,
    body: String,
}

impl Page {
    fn header(&self, name: &str) -> &str {
        self.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
    }
    fn cookies(&self) -> Vec<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(String::from))
            .collect()
    }
    fn token(&self) -> String {
        let marker = "name=\"_token\" value=\"";
        let start = self.body.find(marker).expect("csrf field") + marker.len();
        self.body[start..].split('"').next().unwrap().to_string()
    }
    #[track_caller]
    fn assert_hardened(&self) {
        assert!(
            self.header("content-security-policy").starts_with("default-src 'self'"),
            "CSP on {}",
            self.status
        );
        assert_eq!(self.header("x-frame-options"), "DENY");
        assert_eq!(self.header("referrer-policy"), "same-origin");
        assert_eq!(self.header("cache-control"), "no-store");
    }
}

/// A browser: one client certificate and a cookie jar.
struct Browser {
    client: Client,
    jar: BTreeMap<String, String>,
    extra: Vec<(&'static str, &'static str)>,
}

impl Browser {
    fn new(client: Client) -> Self {
        Browser {
            client,
            jar: BTreeMap::new(),
            extra: Vec::new(),
        }
    }

    async fn send(&mut self, method: &str, path: &str, origin: Option<&str>, form: &[(&str, &str)]) -> Page {
        let tls = self.client.connect().await.expect("TLS connect");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
        tokio::spawn(conn);
        let body = form
            .iter()
            .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let mut request = Request::builder().method(method).uri(path).header("host", "localhost");
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        for (name, value) in &self.extra {
            request = request.header(*name, *value);
        }
        if !self.jar.is_empty() {
            let cookie = self
                .jar
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            request = request.header("cookie", cookie);
        }
        if method != "GET" {
            request = request.header("content-type", "application/x-www-form-urlencoded");
        }
        let request = request
            .header("content-length", body.len())
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = String::from_utf8_lossy(&response.into_body().collect().await.unwrap().to_bytes()).to_string();
        let page = Page { status, headers, body };
        for cookie in page.cookies() {
            let pair = cookie.split(';').next().unwrap();
            if let Some((name, value)) = pair.split_once('=') {
                self.jar.insert(name.into(), value.into());
            }
        }
        page
    }

    async fn get(&mut self, path: &str) -> Page {
        self.send("GET", path, None, &[]).await
    }

    /// POST a panel form the way the browser does: token from the page, same Origin.
    async fn submit(&mut self, page_path: &str, action: &str, fields: &[(&str, &str)]) -> Page {
        let token = self.get(page_path).await.token();
        let mut form = vec![("_token", token.as_str())];
        form.extend_from_slice(fields);
        self.send("POST", action, Some(ORIGIN), &form).await
    }

    async fn login(&mut self, username: &str) -> Page {
        self.submit(
            "/admin/login",
            "/admin/login",
            &[("username", username), ("password", PASSWORD)],
        )
        .await
    }
}

fn encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn admin_browser(world: &World) -> Browser {
    Browser::new(world.node.client(Some(&world.admin_identity)))
}

async fn logged_in(world: &World) -> Browser {
    let mut browser = admin_browser(world);
    let page = browser.login("admin").await;
    assert_eq!(page.status, 303, "login: {}", page.body);
    browser
}

#[laravel::test(app = node)]
async fn without_certificate_even_the_login_page_is_refused(app: Application) {
    let world = World::new(&app).await;
    let mut browser = Browser::new(world.node.client(None));
    let page = browser.get("/admin/login").await;
    assert_eq!(page.status, 403);
    assert!(page.body.contains("Yönetici sertifikası gerekli"));
    assert!(!page.body.contains("name=\"password\""));
    page.assert_hardened();
    assert_eq!(browser.get("/admin/does-not-exist").await.status, 403);
}

#[laravel::test(app = node)]
async fn a_certificate_that_is_not_the_admin_browser_certificate_is_refused(app: Application) {
    let world = World::new(&app).await;
    let stranger: Identity = world.pki.identity("stranger-browser");
    let mut browser = Browser::new(world.node.client(Some(&stranger)));
    let page = browser.get("/admin/login").await;
    assert_eq!(page.status, 403);
    assert!(page.body.contains("etkin bir yöneticiye kayıtlı değil"));
    // Password alone over a foreign certificate does not open a session either.
    let refused = browser
        .send(
            "POST",
            "/admin/login",
            Some(ORIGIN),
            &[("username", "admin"), ("password", PASSWORD)],
        )
        .await;
    assert_eq!(refused.status, 403);
}

#[laravel::test(app = node)]
async fn login_sets_a_strict_secure_httponly_cookie_and_logout_ends_it(app: Application) {
    let world = World::new(&app).await;
    let mut browser = admin_browser(&world);
    let login = browser.get("/admin/login").await;
    assert_eq!(login.status, 200);
    login.assert_hardened();
    assert!(login.body.contains("Sertifika algılandı"));

    let wrong = browser
        .submit(
            "/admin/login",
            "/admin/login",
            &[("username", "admin"), ("password", "wrong password!")],
        )
        .await;
    assert_eq!(wrong.status, 401);
    assert!(wrong.body.contains("Kullanıcı adı veya parola hatalı"));

    let page = browser.login("admin").await;
    assert_eq!(page.status, 303);
    assert_eq!(page.header("location"), "/admin");
    page.assert_hardened();
    let cookie = page
        .cookies()
        .into_iter()
        .find(|c| c.starts_with("guide_panel="))
        .expect("session cookie");
    let lower = cookie.to_ascii_lowercase();
    for attribute in ["secure", "httponly", "samesite=strict", "path=/admin"] {
        assert!(lower.contains(attribute), "{attribute} missing in {cookie}");
    }
    assert!(
        page.cookies().iter().all(|c| !c.starts_with("XSRF-TOKEN=")),
        "readable XSRF cookie leaked"
    );
    // The only cookie is the opaque (encrypted) session id; no token is handed to the browser.
    assert_eq!(page.cookies().len(), 1, "{:?}", page.cookies());

    let overview = browser.get("/admin").await;
    assert_eq!(overview.status, 200, "{}", overview.body);
    assert!(overview.body.contains("Genel bakış"));
    assert!(overview.body.contains("Son ölçüm"));
    overview.assert_hardened();

    let out = browser.submit("/admin", "/admin/logout", &[]).await;
    assert_eq!(out.status, 303);
    let after = browser.get("/admin").await;
    assert_eq!(after.status, 303);
    assert_eq!(after.header("location"), "/admin/login");
    after.assert_hardened();
    let rows = laravel::db::query!(
        "SELECT COUNT(*) FROM auth_sessions WHERE device_id IS NULL AND revoked_at IS NULL AND revoke_reason IS NULL"
    )
    .scalar::<i64>()
    .await
    .unwrap()
    .unwrap();
    // World::new logged the admin into the API once; the panel session is revoked.
    assert_eq!(rows, 1);
}

#[laravel::test(app = node)]
async fn every_post_needs_the_csrf_token_and_the_same_origin(app: Application) {
    let world = World::new(&app).await;
    let mut browser = logged_in(&world).await;
    let token = browser.get("/admin/users").await.token();
    let fields = |name: &'static str| {
        vec![
            ("username", name),
            ("display_name", "Deneme"),
            ("password", PASSWORD),
            ("role", "user"),
        ]
    };

    let mut without_token = fields("nocsrf");
    without_token.push(("_token", "forged"));
    let page = browser.send("POST", "/admin/users", Some(ORIGIN), &without_token).await;
    assert_eq!(page.status, 403);
    page.assert_hardened();
    assert!(page.body.contains("Güvenlik denetimi başarısız"));
    let page = browser
        .send("POST", "/admin/users", Some(ORIGIN), &fields("nocsrf2"))
        .await;
    assert_eq!(page.status, 403);

    // A browser claiming same-origin still needs the token (the framework shortcut is not used).
    browser.extra = vec![("sec-fetch-site", "same-origin")];
    let page = browser
        .send("POST", "/admin/users", Some(ORIGIN), &fields("fetchsite"))
        .await;
    assert_eq!(page.status, 403);
    browser.extra.clear();

    let mut cross = fields("cross");
    cross.push(("_token", token.as_str()));
    assert_eq!(
        browser
            .send("POST", "/admin/users", Some("https://evil.example"), &cross)
            .await
            .status,
        403
    );
    assert_eq!(browser.send("POST", "/admin/users", None, &cross).await.status, 403);

    let mut good = fields("deneme.kullanici");
    good.push(("_token", token.as_str()));
    let page = browser.send("POST", "/admin/users", Some(ORIGIN), &good).await;
    assert_eq!(page.status, 303, "{}", page.body);
    let created = laravel::db::query!(
        "SELECT COUNT(*) FROM users WHERE username IN ('nocsrf','nocsrf2','cross','deneme.kullanici')"
    )
    .scalar::<i64>()
    .await
    .unwrap();
    assert_eq!(created, Some(1));
}

#[laravel::test(app = node)]
async fn a_created_user_is_listed_in_a_new_session_and_session_revocation_logs_out(app: Application) {
    let world = World::new(&app).await;
    let mut first = logged_in(&world).await;
    let page = first
        .submit(
            "/admin/users",
            "/admin/users",
            &[
                ("username", "ayse.k"),
                ("display_name", "Ayşe K."),
                ("password", PASSWORD),
                ("role", "user"),
            ],
        )
        .await;
    assert_eq!(page.status, 303);
    let listed = first.get("/admin/users").await;
    assert!(listed.body.contains("ayse.k oluşturuldu"));
    assert!(!listed.body.contains(PASSWORD), "password must not be echoed");

    let mut second = logged_in(&world).await;
    let list = second.get("/admin/users?q=ayse").await;
    assert_eq!(list.status, 200);
    assert!(list.body.contains("ayse.k") && list.body.contains("Ayşe K."));
    assert!(
        second
            .get("/admin/users?q=yok-boyle-biri")
            .await
            .body
            .contains("Aramayla eşleşen kullanıcı yok")
    );

    // "Oturumları kapat" on the administrator ends both live panel sessions on their next request.
    let admin_id = laravel::db::query!("SELECT id FROM users WHERE username = 'admin'")
        .scalar::<String>()
        .await
        .unwrap()
        .unwrap();
    let page = second
        .submit("/admin/users", &format!("/admin/users/{admin_id}/sessions"), &[])
        .await;
    assert_eq!(page.status, 303);
    for browser in [&mut first, &mut second] {
        let page = browser.get("/admin/users").await;
        assert_eq!(page.status, 303);
        assert_eq!(page.header("location"), "/admin/login");
    }
}

#[laravel::test(app = node)]
async fn an_idle_panel_session_expires(app: Application) {
    let world = World::new(&app).await;
    let mut browser = logged_in(&world).await;
    assert_eq!(browser.get("/admin").await.status, 200);
    let stale = app::services::support::now_ms() - 11 * 60 * 1000;
    laravel::db::query!("UPDATE auth_sessions SET rotated_at = {stale} WHERE device_id IS NULL AND revoked_at IS NULL")
        .update()
        .await
        .unwrap();
    let page = browser.get("/admin").await;
    assert_eq!(page.status, 303);
    assert!(browser.get("/admin/login").await.body.contains("Oturumunuz sona erdi"));
}

#[laravel::test(app = node)]
async fn device_approval_requires_the_key_fingerprint(app: Application) {
    let world = World::new(&app).await;
    let user = world.user("ali.y").await;
    let (device, now) = (uuid::Uuid::new_v4().to_string(), app::services::support::now_ms());
    laravel::db::query!(
        "INSERT INTO devices (id, user_id, name, status, cert_fingerprint, current_key_version, created_at) VALUES ({device}, {user}, 'ali-laptop', 'PENDING', 'test-cert-fp', 1, {now})"
    )
    .insert()
    .await
    .unwrap();
    laravel::db::query!(
        "INSERT INTO device_keys (device_id, version, sign_public_key, wrap_public_key, fingerprint, created_at) VALUES ({device}, 1, 'sign', 'wrap', 'q8ZtAAAABBBBCCCCLm2x', {now})"
    )
    .insert()
    .await
    .unwrap();
    let mut browser = logged_in(&world).await;
    let list = browser.get("/admin/devices").await;
    assert!(list.body.contains("ali-laptop") && list.body.contains("Onay bekliyor"));
    assert!(
        !list.body.contains("q8ZtAAAABBBBCCCCLm2x"),
        "full server fingerprint must not be shown"
    );
    assert!(list.body.contains("name=\"key_fingerprint\" required"));

    let action = format!("/admin/devices/{device}/approve");
    let page = browser
        .submit("/admin/devices", &action, &[("key_fingerprint", "")])
        .await;
    assert_eq!(page.status, 303);
    assert!(
        browser
            .get("/admin/devices")
            .await
            .body
            .contains("Anahtar parmak izi zorunludur")
    );
    browser
        .submit("/admin/devices", &action, &[("key_fingerprint", "yanlis-iz")])
        .await;
    assert!(
        browser
            .get("/admin/devices")
            .await
            .body
            .contains("Parmak izi eşleşmiyor")
    );
    let status = laravel::db::query!("SELECT status FROM devices WHERE id = {device}")
        .scalar::<String>()
        .await
        .unwrap();
    assert_eq!(status.as_deref(), Some("PENDING"));

    browser
        .submit(
            "/admin/devices",
            &action,
            &[("key_fingerprint", "q8ZtAAAABBBBCCCCLm2x")],
        )
        .await;
    assert!(
        browser
            .get("/admin/devices")
            .await
            .body
            .contains("ali-laptop onaylandı")
    );

    // The enrollment code is shown once, in the POST response only.
    let page = browser
        .submit("/admin/devices", "/admin/enrollments", &[("user_id", user.as_str())])
        .await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("Yalnız bir kez gösterilir"));
    assert_eq!(page.header("cache-control"), "no-store");
}

#[laravel::test(app = node)]
async fn a_stale_settings_version_is_a_409_with_reload(app: Application) {
    let world = World::new(&app).await;
    let mut browser = logged_in(&world).await;
    let settings = browser.get("/admin/settings").await;
    assert_eq!(settings.status, 200);
    assert!(settings.body.contains("Ayar sürümü 1"));
    let base = [
        ("version", "1"),
        ("ttl_minutes", "720"),
        ("user_quota_gb", "5"),
        ("node_quota_gb", "50"),
        ("message_ttl_days", "30"),
        ("cidrs", ""),
    ];

    // Step 1 shows the change summary; nothing is saved yet.
    let summary = browser.submit("/admin/settings", "/admin/settings", &base).await;
    assert_eq!(summary.status, 200, "{}", summary.body);
    assert!(summary.body.contains("Değişiklik özeti") && summary.body.contains("12 sa"));
    let mut confirmed = base.to_vec();
    confirmed.push(("confirm", "1"));
    let saved = browser.submit("/admin/settings", "/admin/settings", &confirmed).await;
    assert_eq!(saved.status, 303);
    assert!(
        browser
            .get("/admin/settings")
            .await
            .body
            .contains("Ayarlar kaydedildi (sürüm 2)")
    );
    assert_eq!(app::services::settings::current().await.unwrap().ttl_secs, 720 * 60);

    // Another session saved first: the old form is refused with a reload hint.
    let stale = browser.submit("/admin/settings", "/admin/settings", &confirmed).await;
    assert_eq!(stale.status, 409);
    assert!(stale.body.contains("Ayarlar başka bir oturumda değişti"));
    assert!(stale.body.contains("Güncel ayarları yeniden yükle"));

    // A CIDR list that excludes this administrator (127.0.0.1) needs an explicit acknowledgement.
    let lockout = [
        ("version", "2"),
        ("ttl_minutes", "720"),
        ("user_quota_gb", "5"),
        ("node_quota_gb", "50"),
        ("message_ttl_days", "30"),
        ("cidrs", "10.99.0.0/16"),
        ("confirm", "1"),
    ];
    let warned = browser.submit("/admin/settings", "/admin/settings", &lockout).await;
    assert_eq!(warned.status, 200);
    assert!(
        warned.body.contains("yönetici erişiminizi kesecek")
            && warned.body.contains("guide-edge admin:recover-network")
    );
    assert!(!warned.body.contains("127.0.0.1"), "no raw IP in the panel");
    assert_eq!(app::services::settings::current().await.unwrap().version, 2);
}

#[laravel::test(app = node)]
async fn a_service_key_secret_is_shown_once(app: Application) {
    let world = World::new(&app).await;
    let mut browser = logged_in(&world).await;
    let collector = world.pki.identity("metrics-collector");
    let created = browser
        .submit(
            "/admin/service-keys",
            "/admin/service-keys",
            &[
                ("name", "olcum"),
                ("cert_fingerprint", collector.fingerprint.as_str()),
                ("ttl_days", "30"),
            ],
        )
        .await;
    assert_eq!(created.status, 200, "{}", created.body);
    let start = created.body.find("gsk_").expect("secret shown");
    let secret: String = created.body[start..]
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '<')
        .collect();
    assert_eq!(created.header("cache-control"), "no-store");
    let list = browser.get("/admin/service-keys").await;
    assert!(list.body.contains("olcum") && list.body.contains("Etkin"));
    assert!(
        !list.body.contains(&secret) && !list.body.contains("gsk_"),
        "secret must not be shown again"
    );
}

#[laravel::test(app = node)]
async fn the_audit_view_is_masked_and_cursor_paged(app: Application) {
    let world = World::new(&app).await;
    let transfer = uuid::Uuid::new_v4().to_string();
    for _ in 0..60 {
        let transfer = transfer.clone();
        app::services::support::tx(async move |_| {
            app::services::audit::append(app::services::audit::Event::new("test.event").transfer(&transfer)).await?;
            Ok(())
        })
        .await
        .unwrap();
    }
    let mut browser = logged_in(&world).await;
    let first = browser.get("/admin/audit?type=test.event").await;
    assert_eq!(first.status, 200);
    assert_eq!(first.body.matches("<td class=\"mono\">test.event</td>").count(), 50);
    assert!(!first.body.contains(&transfer), "transfer reference must be masked");
    let marker = "&amp;before=";
    let start = first.body.find(marker).expect("next page link") + marker.len();
    let cursor: String = first.body[start..].chars().take_while(char::is_ascii_digit).collect();
    let second = browser
        .get(&format!("/admin/audit?type=test.event&before={cursor}"))
        .await;
    assert_eq!(second.body.matches("<td class=\"mono\">test.event</td>").count(), 10);
    assert!(!second.body.contains(marker), "last page has no next link");
    let filtered = browser
        .get(&format!("/admin/audit?transfer={transfer}&result=denied"))
        .await;
    assert!(filtered.body.contains("Bu filtreyle eşleşen kayıt yok"));
    let verified = browser.get("/admin/audit?verify=1").await;
    assert!(verified.body.contains("Tutarlı"), "{}", verified.body);
    // Read-only: no form posts anywhere on the audit page.
    assert!(!verified.body.contains("action=\"/admin/audit\" method=\"POST\""));
}

#[laravel::test(app = node)]
async fn every_screen_renders_with_security_headers(app: Application) {
    let world = World::new(&app).await;
    let mut browser = logged_in(&world).await;
    for path in [
        "/admin",
        "/admin/transfers",
        "/admin/users",
        "/admin/devices",
        "/admin/settings",
        "/admin/service-keys",
        "/admin/audit",
    ] {
        let page = browser.get(path).await;
        assert_eq!(page.status, 200, "{path}: {}", page.body);
        page.assert_hardened();
        assert!(page.body.contains("/assets/guide.css") && page.body.contains("/assets/panel.js"));
        for attr in [
            "src=\"http",
            "href=\"http",
            "url(http",
            "action=\"http",
            "src=\"//",
            "href=\"//",
        ] {
            assert!(!page.body.contains(attr), "{path}: external reference {attr}");
        }
        assert!(page.body.contains("Bağlantı koptu"), "{path}: offline state");
    }
    let missing = browser.get("/admin/nope").await;
    assert_eq!(missing.status, 404);
    missing.assert_hardened();
}

async fn seed_transfers(world: &World) -> String {
    let alice = world.user("ali.y").await;
    let now = app::services::support::now_ms();
    let device = uuid::Uuid::new_v4().to_string();
    laravel::db::query!(
        "INSERT INTO devices (id, user_id, name, status, cert_fingerprint, current_key_version, created_at) VALUES ({device}, {alice}, 'ali-pc', 'ACTIVE', 'seed-fp', 1, {now})"
    )
    .insert()
    .await
    .unwrap();
    let mut first = String::new();
    for (i, (state, route)) in [
        ("DELIVERED", "P2P"),
        ("QUEUED", "STORE"),
        ("UPLOADING", "TCP"),
        ("EXPIRED", "STORE"),
        ("CANCELLED", "PENDING"),
    ]
    .iter()
    .cycle()
    .take(55)
    .enumerate()
    {
        let id = uuid::Uuid::new_v4().to_string();
        if i == 0 {
            first = id.clone();
        }
        let (at, size) = (now - i as i64 * 1000, 1_240_000_000 + i as i64);
        let (state, route) = (state.to_string(), route.to_string());
        laravel::db::query!(
            "INSERT INTO transfers (id, sender_user_id, sender_device_id, sender_key_version, recipient_user_id, recipient_device_id, recipient_key_version,
              size_bytes, chunk_count, state, route, version, created_at, expires_at, updated_at)
             VALUES ({id}, {alice}, {device}, 1, {alice}, {device}, 1, {size}, 1, {state}, {route}, 1, {at}, {at} + 86400000, {at})"
        )
        .insert()
        .await
        .unwrap();
    }
    first
}

#[laravel::test(app = node)]
async fn transfers_are_masked_labelled_filtered_and_paged(app: Application) {
    let world = World::new(&app).await;
    let first = seed_transfers(&world).await;
    let mut browser = logged_in(&world).await;
    let page = browser.get("/admin/transfers").await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert_eq!(page.body.matches("<td class=\"mono\">").count(), 50);
    assert!(!page.body.contains(&first), "full transfer id must not be shown");
    assert!(page.body.contains(&format!("{}…", &first[..4])));
    for (tone, icon, label) in [
        ("ok", "status-delivered", "Teslim edildi"),
        ("info", "status-queued", "Kuyrukta"),
        ("err", "status-expired", "Süresi doldu"),
    ] {
        let start = format!("<span class=\"tag {tone}\"><svg class=\"ico\"");
        let at = page.body.find(&start).unwrap_or_else(|| panic!("{tone} tag with icon"));
        assert!(
            page.body[at..].contains(&format!("</svg>{label}</span>")),
            "{label} next to its {icon} icon"
        );
    }
    assert!(page.body.contains("1,24 GB"));
    let marker = "&amp;before=";
    let start = page.body.find(marker).expect("next page") + marker.len();
    let cursor: String = page.body[start..].chars().take_while(|c| *c != '"').collect();
    let second = browser.get(&format!("/admin/transfers?before={cursor}")).await;
    assert_eq!(second.body.matches("<td class=\"mono\">").count(), 5);
    let filtered = browser.get("/admin/transfers?state=QUEUED").await;
    assert_eq!(filtered.body.matches("<td class=\"mono\">").count(), 11);
    assert!(!filtered.body.contains("Teslim edildi</span>"));
    assert!(browser.get("/admin").await.body.contains("Son aktarımlar"));
}

#[laravel::test(app = node)]
async fn directory_users_get_a_badge_and_no_role_editing(app: Application) {
    let world = World::new(&app).await;
    let id = world.user("dizin.kullanici").await;
    laravel::db::query!("UPDATE users SET auth_source = 'ldap' WHERE id = {id}")
        .update()
        .await
        .unwrap();
    let mut browser = logged_in(&world).await;
    let page = browser.get("/admin/users?q=dizin").await;
    assert!(page.body.contains(">LDAP</span>"));
    assert!(!page.body.contains(&format!("/admin/users/{id}/roles")));
    assert!(
        page.body.contains(&format!("/admin/users/{id}/status")),
        "lock stays available"
    );
    browser
        .submit(
            "/admin/users",
            &format!("/admin/users/{id}/roles"),
            &[("role", "admin")],
        )
        .await;
    assert!(
        browser
            .get("/admin/users")
            .await
            .body
            .contains("kurum dizininden (LDAP) yönetilir")
    );
    let roles = laravel::db::query!("SELECT roles FROM users WHERE id = {id}")
        .scalar::<String>()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(roles, "[\"USER\"]");
    let settings = browser.get("/admin/settings").await;
    assert!(settings.body.contains("Kurum dizini (LDAP)"));
}

#[laravel::test(app = node)]
async fn the_absolute_limit_ends_an_active_session_and_panel_js_is_served(app: Application) {
    let world = World::new(&app).await;
    let mut browser = logged_in(&world).await;
    let old = app::services::support::now_ms() - 8 * 3600 * 1000 - 1000;
    laravel::db::query!("UPDATE auth_sessions SET created_at = {old} WHERE device_id IS NULL AND revoked_at IS NULL")
        .update()
        .await
        .unwrap();
    assert_eq!(browser.get("/admin").await.status, 303);
    let js = world.node.client(None).get("/assets/panel.js").await;
    js.expect(200);
    assert!(String::from_utf8_lossy(&js.body).contains("Bağlantı") || js.body.len() > 100);
}

#[laravel::test(app = node)]
async fn untouched_settings_fields_keep_their_exact_values(app: Application) {
    let world = World::new(&app).await;
    laravel::db::query!("UPDATE settings SET ttl_secs = 330, user_quota_bytes = 5123456789")
        .update()
        .await
        .unwrap();
    let mut browser = logged_in(&world).await;
    let form = [
        ("version", "1"),
        ("ttl_minutes", "5"),
        ("user_quota_gb", "5,1"),
        ("node_quota_gb", "50,0"),
        ("message_ttl_days", "45"),
        ("cidrs", ""),
        ("confirm", "1"),
    ];
    let page = browser.submit("/admin/settings", "/admin/settings", &form).await;
    assert_eq!(page.status, 303, "{}", page.body);
    let current = app::services::settings::current().await.unwrap();
    assert_eq!(
        (current.ttl_secs, current.user_quota_bytes, current.message_ttl_secs),
        (330, 5123456789, 45 * 86400)
    );
}

/// Icons and textures stay within CSP (`img-src 'self'`, `style-src 'self'`): icons are inline SVG,
/// textures come from `/assets`, no page or stylesheet references another origin or inline style.
#[laravel::test(app = node)]
async fn icons_and_textures_need_no_external_request(app: Application) {
    let world = World::new(&app).await;
    seed_transfers(&world).await;
    let mut refused = Browser::new(world.node.client(None));
    let mut pages = vec![refused.get("/admin").await];
    let mut login = admin_browser(&world);
    pages.push(login.get("/admin/login").await);
    let mut browser = logged_in(&world).await;
    for path in [
        "/admin",
        "/admin/transfers",
        "/admin/audit",
        "/admin/users",
        "/admin/devices",
        "/admin/settings",
        "/admin/service-keys",
    ] {
        let page = browser.get(path).await;
        assert_eq!(page.status, 200, "{path}: {}", page.body);
        assert!(page.body.contains("<svg class=\"ico\""), "{path} shows icons");
        pages.push(page);
    }
    for page in &pages {
        page.assert_hardened();
        let body = &page.body;
        assert!(
            !body.contains("<style") && !body.contains(" style=") && !body.contains("<img"),
            "inline style or image"
        );
        // Every embedded icon is decorative and hidden from assistive technology.
        assert_eq!(body.matches("<svg class=\"ico\"").count(), body.matches("<svg class=\"ico\" width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" aria-hidden=\"true\" focusable=\"false\">").count());
        for attr in ["src=\"", "href=\"", "action=\""] {
            for value in body.split(attr).skip(1).map(|rest| rest.split('"').next().unwrap()) {
                assert!(
                    !value.contains("//") && !value.starts_with("data:") && !value.starts_with("javascript:"),
                    "external {attr}{value}"
                );
            }
        }
    }
    let css = String::from_utf8(include_bytes!("../../public/assets/guide.css").to_vec()).unwrap();
    for value in css
        .split("url(")
        .skip(1)
        .map(|rest| rest.split(')').next().unwrap().trim_matches('"'))
    {
        assert!(
            !value.contains("//") && !value.starts_with("data:"),
            "external url({value})"
        );
    }
    for texture in [
        "textures/serit.webp",
        "textures/zemin.webp",
        "textures/giris.webp",
        "textures/bos-durum.webp",
    ] {
        assert!(css.contains(texture), "{texture} used");
        let mut anonymous = Browser::new(world.node.client(None));
        let served = anonymous.get(&format!("/assets/{texture}")).await;
        assert_eq!(served.status, 200, "{texture}");
    }
    for svg in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/resources/views/partials/icons")).unwrap() {
        let text = std::fs::read_to_string(svg.unwrap().path()).unwrap();
        assert!(
            !text.contains("href") && !text.contains("url(") && !text.contains("<script"),
            "icon refers elsewhere"
        );
    }
}

/// The read-receipt policy alone is a change: summary first, then saved through the hidden field.
#[laravel::test(app = node)]
async fn read_receipts_policy_is_toggled_from_the_settings_page(app: Application) {
    let world = World::new(&app).await;
    let mut browser = logged_in(&world).await;
    let page = browser.get("/admin/settings").await;
    assert!(page.body.contains("Okundu bilgisi"));
    let now = app::services::settings::current().await.unwrap();
    let (version, ttl, user, node, days) = (
        now.version.to_string(),
        (now.ttl_secs / 60).to_string(),
        format!("{:.1}", now.user_quota_bytes as f64 / 1e9),
        format!("{:.1}", now.node_quota_bytes as f64 / 1e9),
        (now.message_ttl_secs / 86400).to_string(),
    );
    let base = [
        ("version", version.as_str()),
        ("ttl_minutes", ttl.as_str()),
        ("user_quota_gb", user.as_str()),
        ("node_quota_gb", node.as_str()),
        ("message_ttl_days", days.as_str()),
        ("cidrs", ""),
        ("read_receipts", "off"),
    ];
    let summary = browser.submit("/admin/settings", "/admin/settings", &base).await;
    assert_eq!(summary.status, 200, "{}", summary.body);
    assert!(summary.body.contains("Okundu bilgisi") && summary.body.contains("Kapalı"));
    assert!(summary.body.contains(r#"name="read_receipts" value="off""#));
    let mut confirmed = base.to_vec();
    confirmed.push(("confirm", "1"));
    let saved = browser.submit("/admin/settings", "/admin/settings", &confirmed).await;
    assert_eq!(saved.status, 303, "{}", saved.body);
    assert!(!app::services::settings::current().await.unwrap().read_receipts_enabled);
}

fn node_with_plaintext_ldap() -> Application {
    app::testing::node_with(
        &app::testing::fresh_dir(),
        &[("GUIDE_LDAP_URL", "ldap://dizin.example")],
    )
}

/// An invalid LDAP configuration is not shown as "not configured", and permanent errors do not
/// advise trying again.
#[laravel::test(app = node_with_plaintext_ldap)]
async fn permanent_errors_are_named_in_the_panel(app: Application) {
    use app::http::handlers::panel::message;
    let world = World::new(&app).await;
    let mut browser = logged_in(&world).await;
    let page = browser.get("/admin/settings").await;
    assert!(page.body.contains("Hatalı yapılandırma"), "{}", page.body);
    assert!(!page.body.contains("Yapılandırılmadı"));
    for code in ["last_local_admin", "issuing_ca_unavailable", "issuing_ca_unreadable"] {
        assert_ne!(message(code), message("unknown"), "{code}");
    }
}

/// Without a configuration the card stays "not configured", even if an old sync error remains.
#[laravel::test(app = node)]
async fn an_old_sync_error_is_not_a_configuration_error(app: Application) {
    let world = World::new(&app).await;
    laravel::db::query!("UPDATE ldap_state SET last_error_code = 'ldap_search_failed' WHERE id = 1")
        .update()
        .await
        .unwrap();
    let mut browser = logged_in(&world).await;
    let page = browser.get("/admin/settings").await;
    assert!(page.body.contains("Yapılandırılmadı"));
    assert!(!page.body.contains("Hatalı yapılandırma"));
}

/// A device row as an enrollment leaves it, with a key fingerprint of the real length.
async fn seed_device(user: &str, name: &str, status: &str, fingerprint: &str) -> String {
    let (device, now) = (uuid::Uuid::new_v4().to_string(), app::services::support::now_ms());
    let cert = format!("cert-{device}");
    laravel::db::query!(
        "INSERT INTO devices (id, user_id, name, status, cert_fingerprint, current_key_version, created_at) VALUES ({device}, {user}, {name}, {status}, {cert}, 1, {now})"
    )
    .insert()
    .await
    .unwrap();
    laravel::db::query!(
        "INSERT INTO device_keys (device_id, version, sign_public_key, wrap_public_key, fingerprint, created_at) VALUES ({device}, 1, 'sign', 'wrap', {fingerprint}, {now})"
    )
    .insert()
    .await
    .unwrap();
    device
}

async fn device_status(device: &str) -> String {
    laravel::db::query!("SELECT status FROM devices WHERE id = {device}")
        .scalar::<String>()
        .await
        .unwrap()
        .unwrap()
}

/// The employee's screen shows the fingerprint in groups of four; the form takes it as it is read.
#[laravel::test(app = node)]
async fn a_grouped_fingerprint_is_accepted_and_the_code_lifetime_is_chosen(app: Application) {
    let world = World::new(&app).await;
    let user = world.user("ali.y").await;
    let key = "tAeOLFD01K2g-cZ4q8ZtAAAABBBBCCCCLm2x_9Kd0aB";
    let device = seed_device(&user, "ali-laptop", "PENDING", key).await;
    let mut browser = logged_in(&world).await;
    let page = browser.get("/admin/devices").await;
    assert!(page.body.contains("Boşluklar önemsiz, büyük küçük harf önemli."));

    let groups: Vec<&str> = (0..key.len())
        .step_by(4)
        .map(|i| &key[i..(i + 4).min(key.len())])
        .collect();
    let action = format!("/admin/devices/{device}/approve");
    let wrong_case = groups.join(" ").to_lowercase();
    browser
        .submit("/admin/devices", &action, &[("key_fingerprint", &wrong_case)])
        .await;
    assert_eq!(device_status(&device).await, "PENDING");
    browser
        .submit("/admin/devices", &action, &[("key_fingerprint", &groups.join("  "))])
        .await;
    assert_eq!(device_status(&device).await, "ACTIVE");

    let lifetimes = async || {
        laravel::db::query!("SELECT (expires_at - created_at) / 60000 FROM enrollments ORDER BY created_at, rowid")
            .select_as::<i64>()
            .await
            .unwrap()
    };
    let hour = [("user_id", user.as_str()), ("ttl_minutes", "60")];
    let page = browser.submit("/admin/devices", "/admin/enrollments", &hour).await;
    assert_eq!(page.status, 200, "{}", page.body);
    for refused in ["61", "1440", "-15", "0", "abc"] {
        let form = [("user_id", user.as_str()), ("ttl_minutes", refused)];
        let page = browser.submit("/admin/devices", "/admin/enrollments", &form).await;
        assert_eq!(page.status, 303, "{refused}");
    }
    assert!(
        browser
            .get("/admin/devices")
            .await
            .body
            .contains("15, 30 ya da 60 dakika")
    );
    assert_eq!(lifetimes().await, [60]);
    // A page opened before the update has no such field.
    let form = [("user_id", user.as_str())];
    browser.submit("/admin/devices", "/admin/enrollments", &form).await;
    assert_eq!(lifetimes().await, [60, 15]);
}

/// Closing an active device or a key in use takes a second step; the first one changes nothing.
#[laravel::test(app = node)]
async fn closing_a_device_or_a_key_needs_a_confirmation(app: Application) {
    let world = World::new(&app).await;
    let user = world.user("ali.y").await;
    let device = seed_device(&user, "ali-laptop", "ACTIVE", "q8ZtAAAABBBBCCCCLm2x").await;
    let pending = seed_device(&user, "ali-tablet", "PENDING", "q8ZtAAAABBBBCCCCLm3y").await;
    let mut browser = logged_in(&world).await;
    let list = browser.get("/admin/devices").await;
    assert!(list.body.contains("aria-label=\"Cihazı kapat: ali-laptop, ali.y\""));

    let action = format!("/admin/devices/{device}/revoke");
    let page = browser.submit("/admin/devices", &action, &[]).await;
    assert_eq!(page.status, 200, "{}", page.body);
    page.assert_hardened();
    for text in [
        "ali-laptop",
        "ali.y",
        "Bu işlem geri alınamaz",
        "Vazgeç",
        "Açık aktarım",
    ] {
        assert!(page.body.contains(text), "{text}");
    }
    assert_eq!(device_status(&device).await, "ACTIVE");
    // The form on that page is all it takes, no script.
    assert!(page.body.contains(&format!("action=\"{action}\"")));
    assert!(page.body.contains("name=\"confirm\" value=\"1\""));
    let token = page.token();
    let form = [("_token", token.as_str()), ("confirm", "1")];
    let page = browser.send("POST", &action, Some(ORIGIN), &form).await;
    assert_eq!(page.status, 303);
    assert_eq!(device_status(&device).await, "REVOKED");

    // Refusing a device that was never approved takes nothing away from anybody.
    let action = format!("/admin/devices/{pending}/revoke");
    assert_eq!(browser.submit("/admin/devices", &action, &[]).await.status, 303);
    assert_eq!(device_status(&pending).await, "REVOKED");

    let collector = world.pki.identity("metrics-collector");
    let form = [("name", "olcum"), ("cert_fingerprint", collector.fingerprint.as_str())];
    browser
        .submit("/admin/service-keys", "/admin/service-keys", &form)
        .await;
    let key = app::services::service_keys::list().await.unwrap().remove(0).id;
    let action = format!("/admin/service-keys/{key}/revoke");
    let revoked = async || {
        app::services::service_keys::list()
            .await
            .unwrap()
            .remove(0)
            .revoked_at
            .is_some()
    };
    let page = browser.submit("/admin/service-keys", &action, &[]).await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("olcum") && page.body.contains("Bu işlem geri alınamaz"));
    assert!(!revoked().await);
    browser
        .submit("/admin/service-keys", &action, &[("confirm", "1")])
        .await;
    assert!(revoked().await);
}

/// The table cell row of one line of "Sertifikalar, yedek ve dizin".
fn upkeep(page: &Page, label: &str) -> String {
    let start = page
        .body
        .find(&format!("<th scope=\"row\">{label}</th>"))
        .unwrap_or_else(|| panic!("{label}: {}", page.body));
    page.body[start..].split("</tr>").next().unwrap().to_string()
}

#[laravel::test(app = node)]
async fn the_overview_warns_of_expiry_and_missing_backups(app: Application) {
    let world = World::new(&app).await;
    let user = world.user("ali.y").await;
    let device = seed_device(&user, "ali-laptop", "ACTIVE", "q8ZtAAAABBBBCCCCLm2x").await;
    let mut browser = logged_in(&world).await;
    let page = browser.get("/admin").await;
    assert!(upkeep(&page, "Sertifika veren CA").contains("tag ok"));
    assert!(upkeep(&page, "Son yedek").contains("Düzenli yedek yok"));
    assert!(upkeep(&page, "Kurum dizini (LDAP)").contains("Yapılandırılmadı"));
    // The files of the server certificate are not where the node looks for them in this harness.
    assert!(upkeep(&page, "Sunucu sertifikası").contains("Okunamadı"));

    let keys = app::services::support::data_dir().join("keys");
    for (days, tone, text) in [(20, "warn", "19 gün kaldı"), (5, "err", "4 gün kaldı")] {
        let ca = world
            .pki
            .root
            .issue_intermediate("Kisa CA", &["guide.test"], days)
            .unwrap();
        for name in ["issuing-ca.crt", "issuing-ca.key"] {
            std::fs::remove_file(keys.join(name)).unwrap();
        }
        ca.save(&keys.join("issuing-ca.crt"), &keys.join("issuing-ca.key"))
            .unwrap();
        let page = browser.get("/admin").await;
        let row = upkeep(&page, "Sertifika veren CA");
        assert!(row.contains(&format!("tag {tone}")) && row.contains(text), "{row}");
        assert!(page.body.contains(&format!("<li>Sertifika veren CA: {text}")));
        assert!(
            page.body
                .contains(&format!("<div class=\"notice {tone}\" role=\"alert\">"))
        );
    }

    app::services::support::tx(async |_| {
        app::services::audit::append(app::services::audit::Event::new("backup.created")).await?;
        Ok(())
    })
    .await
    .unwrap();
    let row = upkeep(&browser.get("/admin").await, "Son yedek");
    assert!(row.contains("tag ok") && row.contains("dan az önce"), "{row}");
    app.travel(3.days());
    let mut browser = logged_in(&world).await;
    let row = upkeep(&browser.get("/admin").await, "Son yedek");
    assert!(row.contains("tag warn") && row.contains("3 gün 0 sa önce"), "{row}");

    // The end of a device certificate, when it is known.
    let page = browser.get("/admin/devices").await;
    assert!(page.body.contains("Sertifika bitişi") && !page.body.contains("Süresi doldu"));
    let (cert, now) = (format!("cert-{device}"), app::services::support::now_ms());
    let end = now / 1000 - 3600;
    laravel::db::query!(
        "INSERT INTO device_certificates (fingerprint, device_id, serial_hex, not_after, issued_at) VALUES ({cert}, {device}, 'aa', {end}, {now})"
    )
    .insert()
    .await
    .unwrap();
    assert!(browser.get("/admin/devices").await.body.contains("Süresi doldu"));
    app.travel_back();
}

#[laravel::test(app = node)]
async fn a_password_is_reset_from_the_user_row(app: Application) {
    let world = World::new(&app).await;
    let alice = world.member("alice").await;
    alice.client.get("/api/v1/me").await.expect(200);
    let id = laravel::db::query!("SELECT id FROM users WHERE username = 'alice'")
        .scalar::<String>()
        .await
        .unwrap()
        .unwrap();
    let hash = async || {
        laravel::db::query!("SELECT password_hash FROM users WHERE id = {id}")
            .scalar::<String>()
            .await
            .unwrap()
            .unwrap()
    };
    let mut browser = logged_in(&world).await;
    let action = format!("/admin/users/{id}/password");
    let page = browser.get("/admin/users?q=alice").await;
    assert!(page.body.contains(&format!("action=\"{action}\"")));
    assert!(page.body.contains("aria-label=\"Kilitle: alice\""));

    let before = hash().await;
    browser.submit("/admin/users", &action, &[("password", "kısa")]).await;
    assert!(browser.get("/admin/users").await.body.contains("en az 10 karakter"));
    assert_eq!(hash().await, before);
    alice.client.get("/api/v1/me").await.expect(200);

    let new = "yepyeni bir parola";
    browser.submit("/admin/users", &action, &[("password", new)]).await;
    let page = browser.get("/admin/users").await;
    assert!(page.body.contains("alice parolası değişti") && !page.body.contains(new));
    assert_ne!(hash().await, before);
    alice.client.get("/api/v1/me").await.expect(401);

    // A directory account has no local password to reset.
    laravel::db::query!("UPDATE users SET auth_source = 'ldap' WHERE id = {id}")
        .update()
        .await
        .unwrap();
    let page = browser.get("/admin/users?q=alice").await;
    assert!(!page.body.contains(&action) && page.body.contains("Parola kurum dizininde yönetilir"));
    let before = hash().await;
    browser.submit("/admin/users", &action, &[("password", new)]).await;
    assert_eq!(hash().await, before);
}

/// The button starts the pass and returns; the pass goes on without the page.
#[laravel::test(app = node)]
async fn the_sync_button_does_not_wait_for_a_slow_directory(app: Application) {
    let (world, directory) = crate::ldap::setup(&app).await;
    let mut browser = logged_in(&world).await;
    let page = browser
        .submit("/admin/settings", "/admin/settings/ldap/test", &[])
        .await;
    assert_eq!(page.status, 303);
    assert!(browser.get("/admin/settings").await.body.contains("2 etkin üye var"));

    directory.dir.lock().unwrap().search_delay = Some(std::time::Duration::from_secs(6));
    let page = browser
        .submit("/admin/settings", "/admin/settings/ldap/sync", &[])
        .await;
    assert_eq!(page.status, 303);
    assert!(
        crate::ldap::user_id("carol").await.is_none(),
        "answered before the pass ended"
    );
    assert!(browser.get("/admin/settings").await.body.contains("Eşitleme başladı"));
    browser
        .submit("/admin/settings", "/admin/settings/ldap/sync", &[])
        .await;
    assert!(browser.get("/admin/settings").await.body.contains("zaten sürüyor"));
    for _ in 0..150 {
        if app::services::ldap::status().await.last_sync_at.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(crate::ldap::user_id("carol").await.is_some(), "the pass went on");
    let page = browser.get("/admin").await;
    let row = upkeep(&page, "Kurum dizini (LDAP)");
    assert!(row.contains("tag ok") && row.contains("2 dizin kullanıcısı"), "{row}");
}

/// Neither state is a failed connection, and neither may look like all is well.
#[laravel::test(app = node)]
async fn an_empty_group_and_a_mass_disable_are_warnings(app: Application) {
    let (world, directory) = crate::ldap::setup(&app).await;
    for name in ["alice", "carol"] {
        directory.dir.lock().unwrap().set(name, "memberOf", &[]);
    }
    let mut browser = logged_in(&world).await;
    browser
        .submit("/admin/settings", "/admin/settings/ldap/test", &[])
        .await;
    assert!(
        browser
            .get("/admin/settings")
            .await
            .body
            .contains("GUIDE grubu bulunamadı")
    );
    laravel::db::query!("UPDATE ldap_state SET last_error_code = 'ldap_mass_disable', last_sync_at = 1 WHERE id = 1")
        .update()
        .await
        .unwrap();
    let row = upkeep(&browser.get("/admin").await, "Kurum dizini (LDAP)");
    assert!(
        row.contains("tag warn") && row.contains("Çok sayıda hesap kapatıldı") && !row.contains("Başarısız"),
        "{row}"
    );
}

/// The route time limit of 30 s ends in the same Turkish page.
#[laravel::test(app = node_without_debug)]
async fn a_request_over_the_time_limit_gets_a_turkish_page(app: Application) {
    let (world, directory) = crate::ldap::setup(&app).await;
    app::testing::set_limits(app::testing::Limits {
        ldap: Some(std::time::Duration::from_secs(50)),
        ..Default::default()
    });
    let mut browser = logged_in(&world).await;
    directory.dir.lock().unwrap().search_delay = Some(std::time::Duration::from_secs(35));
    let page = browser
        .submit("/admin/settings", "/admin/settings/ldap/test", &[])
        .await;
    assert_eq!(page.status, 503);
    page.assert_hardened();
    assert!(page.body.contains("Sunucu zamanında yanıt veremedi"), "{}", page.body);
    assert!(!page.body.contains("Service Unavailable") && !page.body.contains("<style"));
}

fn node_without_debug() -> Application {
    app::testing::node_with(&app::testing::fresh_dir(), &[("APP_DEBUG", "false")])
}

/// Errors nobody handled still look like the panel: Turkish, no inline style the CSP would block.
#[laravel::test(app = node_without_debug)]
async fn unexpected_errors_are_turkish_pages(app: Application) {
    let world = World::new(&app).await;
    let mut browser = logged_in(&world).await;
    let method = browser.send("PUT", "/admin/users", Some(ORIGIN), &[]).await;
    assert_eq!(method.status, 405);
    method.assert_hardened();
    assert!(method.body.contains("İstek işlenemedi"), "{}", method.body);
    let outside = browser.get("/yok-boyle-bir-sayfa").await;
    assert_eq!(outside.status, 404);
    assert!(outside.body.contains("Sayfa bulunamadı"));

    laravel::db::query!("ALTER TABLE message_deliveries RENAME TO gone")
        .statement()
        .await
        .unwrap();
    let broken = browser.get("/admin").await;
    assert_eq!(broken.status, 500);
    broken.assert_hardened();
    assert!(broken.body.contains("Beklenmeyen hata"), "{}", broken.body);
    for page in [&method, &outside, &broken] {
        assert!(page.header("content-type").starts_with("text/html"));
        assert!(page.body.contains("<html lang=\"tr\">") && page.body.contains("/assets/guide.css"));
        assert!(!page.body.contains("<style") && !page.body.contains(" style="));
        for english in ["Server Error", "Not Allowed", "Not Found", "message_deliveries"] {
            assert!(!page.body.contains(english), "{english}");
        }
    }
}

#[laravel::test(app = node)]
async fn the_user_search_knows_turkish_letters(app: Application) {
    let world = World::new(&app).await;
    for (name, display) in [("kisi.bir", "İsmail Kaya"), ("kisi.iki", "IŞIK Demir")] {
        let id = world.user(name).await;
        laravel::db::query!("UPDATE users SET display_name = {display} WHERE id = {id}")
            .update()
            .await
            .unwrap();
    }
    let mut browser = logged_in(&world).await;
    for (query, found) in [
        ("ismail", "kisi.bir"),
        ("İSMAİL", "kisi.bir"),
        ("ISMAIL", "kisi.bir"),
        ("ışık", "kisi.iki"),
        ("IŞIK", "kisi.iki"),
        ("ADMIN", "admin"),
        (" KISI.BIR ", "kisi.bir"),
    ] {
        let page = browser.get(&format!("/admin/users?q={}", encode(query))).await;
        assert!(
            page.body.contains(&format!("<td class=\"mono\">{found}")),
            "{query} finds {found}"
        );
        assert_eq!(page.body.matches("<td class=\"mono\">").count(), 1, "{query}");
    }
}

/// A refused quota or network names its field and line, and the form keeps what was typed.
#[laravel::test(app = node)]
async fn a_refused_setting_names_its_field_and_line(app: Application) {
    let world = World::new(&app).await;
    let mut browser = logged_in(&world).await;
    let base = [
        ("version", "1"),
        ("ttl_minutes", "720"),
        ("user_quota_gb", "5"),
        ("node_quota_gb", "50"),
        ("message_ttl_days", "30"),
        ("cidrs", ""),
        ("p2p_cidrs", ""),
    ];
    for (field, value, text) in [
        ("user_quota_gb", "beş", "Kullanıcı kotası sıfır ya da daha büyük"),
        ("node_quota_gb", "-1", "Düğüm kotası sıfır ya da daha büyük"),
        (
            "cidrs",
            "10.0.0.0/8\n\n10.10.0/16",
            "İzinli ağlar, 3. satır geçersiz: 10.10.0/16.",
        ),
        (
            "p2p_cidrs",
            "10.0.0.0/8, <b>\n",
            "P2P ağları, 1. satır geçersiz: &lt;b&gt;.",
        ),
    ] {
        let form = base.map(|(k, v)| if k == field { (k, value) } else { (k, v) });
        let page = browser.submit("/admin/settings", "/admin/settings", &form).await;
        assert_eq!(page.status, 422, "{field}");
        assert!(page.body.contains(text), "{field}: {}", page.body);
        assert_eq!(page.body.matches("aria-invalid=\"true\"").count(), 1, "{field}");
        assert!(
            page.body.contains(&format!("aria-describedby=\"{field}-sorun\"")),
            "{field}"
        );
        assert!(page.body.contains("value=\"720\""), "the form keeps the other fields");
    }
}

/// WCAG 1.4.11 and 1.4.3 for the colour pairs of the design system.
#[test]
fn colour_pairs_have_enough_contrast() {
    let css = include_str!("../../public/assets/guide.css");
    let token = |name: &str| {
        let at = css.find(&format!("{name}: #")).unwrap_or_else(|| panic!("{name}")) + name.len() + 3;
        let channel = |i: usize| {
            let c = u8::from_str_radix(&css[at + i..at + i + 2], 16).unwrap() as f64 / 255.0;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(0) + 0.7152 * channel(2) + 0.0722 * channel(4)
    };
    for (front, back, least) in [
        ("--field-line", "--surface", 3.0),
        ("--focus", "--surface", 3.0),
        ("--focus-night", "--night", 3.0),
        ("--text", "--surface", 4.5),
        ("--muted", "--canvas", 4.5),
        ("--steel", "--canvas", 4.5),
        ("--ok", "--ok-bg", 4.5),
        ("--warn", "--warn-bg", 4.5),
        ("--err", "--err-bg", 4.5),
        ("--info", "--info-bg", 4.5),
    ] {
        let (a, b) = (token(front), token(back));
        let ratio = (a.max(b) + 0.05) / (a.min(b) + 0.05);
        assert!(ratio >= least, "{front} on {back}: {ratio:.2}");
    }
    let inputs = css.split("input, select, textarea {").nth(1).unwrap();
    assert!(
        inputs
            .split('}')
            .next()
            .unwrap()
            .contains("border: 1px solid var(--field-line)")
    );
    assert!(css.contains(".masthead :focus-visible, .skip:focus-visible { outline-color: var(--focus-night); }"));
}

/// An account the directory closed opens by itself when the person returns. The panel says so and
/// lets the administrator decide otherwise without opening it first.
#[laravel::test(app = node)]
async fn an_account_closed_by_the_directory_can_be_locked_for_good(app: Application) {
    let (world, directory) = crate::ldap::setup(&app).await;
    app::services::ldap::sync().await.unwrap();
    let id = crate::ldap::user_id("alice").await.unwrap();
    let group = |groups: &[&str]| directory.dir.lock().unwrap().set("alice", "memberOf", groups);
    group(&[]);
    app::services::ldap::sync().await.unwrap();

    let mut browser = logged_in(&world).await;
    let page = browser.get("/admin/users?q=alice").await;
    assert!(page.body.contains("Bu hesabı kurum dizini kapattı"));
    assert!(page.body.contains("aria-label=\"Kilitle: alice\""));
    browser
        .submit(
            "/admin/users",
            &format!("/admin/users/{id}/status"),
            &[("status", "LOCKED")],
        )
        .await;
    let page = browser.get("/admin/users?q=alice").await;
    assert!(!page.body.contains("Bu hesabı kurum dizini kapattı"));
    group(&["cn=GUIDE-Users,ou=groups,dc=guide,dc=test"]);
    app::services::ldap::sync().await.unwrap();
    let user = app::services::auth::find_user(&id).await.unwrap().unwrap();
    assert_eq!(user.status, "LOCKED");
}
