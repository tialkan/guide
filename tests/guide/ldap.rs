//! ADR 0005 L01–L06: LDAP sign-in against an in-process LDAPv3 directory over ldaps (TLS with a
//! test CA). No external service.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use app::services::ldap::{self, LdapSettings};
use futures_util::{SinkExt, StreamExt};
use laravel::testing::prelude::*;
use ldap3_proto::LdapCodec;
use ldap3_proto::control::LdapControl;
use ldap3_proto::proto::*;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;
use tokio_util::codec::Framed;

use crate::support::{Member, PASSWORD, World};

fn node() -> Application {
    app::testing::node()
}

const BASE: &str = "ou=people,dc=guide,dc=test";
const SERVICE_DN: &str = "cn=svc,dc=guide,dc=test";
const SERVICE_PASSWORD: &str = "svc-secret-1";
const USERS: &str = "cn=GUIDE-Users,ou=groups,dc=guide,dc=test";
const ADMINS: &str = "cn=GUIDE-Admins,ou=groups,dc=guide,dc=test";

#[derive(Clone)]
struct Entry {
    dn: String,
    password: String,
    attrs: HashMap<String, Vec<String>>,
}

#[derive(Default)]
pub struct Directory {
    entries: Vec<Entry>,
    /// Filters received, for the injection test.
    filters: Vec<LdapFilter>,
    /// Simple binds received (DN only).
    binds: Vec<String>,
    /// Accept searches (or user binds) but never answer them.
    silent_search: bool,
    silent_user_bind: bool,
    /// Most entries returned by one search (Active Directory `MaxPageSize`); more need RFC 2696 paging.
    max_page: Option<usize>,
    /// Fail the page that starts at this entry, after sending its entries.
    fail_page_at: Option<usize>,
    pages: usize,
    /// (username, attribute) the service account may search by but not read.
    hidden: Option<(String, String)>,
    /// Answer searches only after this long.
    pub search_delay: Option<Duration>,
}

impl Directory {
    fn add(&mut self, username: &str, password: &str, groups: &[&str]) {
        let mut attrs = HashMap::new();
        attrs.insert("sAMAccountName".to_string(), vec![username.to_string()]);
        attrs.insert("objectClass".to_string(), vec!["user".to_string()]);
        attrs.insert("displayName".to_string(), vec![format!("{username} Dizin")]);
        attrs.insert("entryUUID".to_string(), vec![uuid::Uuid::new_v4().to_string()]);
        attrs.insert("userAccountControl".to_string(), vec!["512".to_string()]);
        attrs.insert("memberOf".to_string(), groups.iter().map(|g| g.to_string()).collect());
        self.entries.push(Entry {
            dn: format!("cn={username},{BASE}"),
            password: password.into(),
            attrs,
        });
    }

    pub fn set(&mut self, username: &str, attr: &str, values: &[&str]) {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.attrs["sAMAccountName"][0] == username)
            .unwrap();
        entry
            .attrs
            .insert(attr.into(), values.iter().map(|v| v.to_string()).collect());
    }
}

fn values<'a>(entry: &'a Entry, attr: &str) -> Vec<&'a String> {
    entry
        .attrs
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(attr))
        .flat_map(|(_, v)| v.iter())
        .collect()
}

fn matches(entry: &Entry, filter: &LdapFilter) -> bool {
    match filter {
        LdapFilter::And(all) => all.iter().all(|f| matches(entry, f)),
        LdapFilter::Or(any) => any.iter().any(|f| matches(entry, f)),
        LdapFilter::Not(f) => !matches(entry, f),
        LdapFilter::Present(attr) => !values(entry, attr).is_empty(),
        LdapFilter::Equality(attr, value) => values(entry, attr).iter().any(|v| v.eq_ignore_ascii_case(value)),
        LdapFilter::Substring(attr, sub) => values(entry, attr).iter().any(|v| {
            let v = v.to_ascii_lowercase();
            let mut rest = v.as_str();
            if let Some(initial) = &sub.initial {
                let Some(r) = rest.strip_prefix(&initial.to_ascii_lowercase()) else {
                    return false;
                };
                rest = r;
            }
            for part in &sub.any {
                let Some(at) = rest.find(&part.to_ascii_lowercase()) else {
                    return false;
                };
                rest = &rest[at + part.len()..];
            }
            sub.final_
                .as_ref()
                .is_none_or(|f| rest.ends_with(&f.to_ascii_lowercase()))
        }),
        _ => false,
    }
}

fn done(code: LdapResultCode) -> LdapResult {
    LdapResult {
        code,
        matcheddn: String::new(),
        message: String::new(),
        referral: Vec::new(),
    }
}

/// A minimal LDAPv3 server: simple bind, search (base/subtree), unbind. ldaps only.
pub struct TestLdap {
    port: u16,
    ca_pem: String,
    pub dir: Arc<Mutex<Directory>>,
}

impl TestLdap {
    async fn start() -> TestLdap {
        let ca = guide_pki::Ca::generate("Test Directory CA").unwrap();
        let (cert, key) = ca.issue_server(&["localhost", "127.0.0.1"]).unwrap();
        let certs = CertificateDer::pem_slice_iter(cert.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(guide_pki::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = Arc::new(Mutex::new(Directory::default()));
        let shared = dir.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    continue;
                };
                let (acceptor, dir) = (acceptor.clone(), shared.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    serve(Framed::new(tls, LdapCodec::default()), dir).await;
                });
            }
        });
        TestLdap {
            port,
            ca_pem: ca.cert_pem,
            dir,
        }
    }

    fn settings(&self, dir: &std::path::Path) -> LdapSettings {
        std::fs::create_dir_all(dir).unwrap();
        let ca_file = dir.join("ldap-ca.pem");
        std::fs::write(&ca_file, &self.ca_pem).unwrap();
        let password_file = dir.join("ldap-bind.pw");
        guide_pki::write_file(&password_file, format!("{SERVICE_PASSWORD}\n").as_bytes(), 0o600).unwrap();
        LdapSettings {
            url: format!("ldaps://localhost:{}", self.port),
            starttls: false,
            ca_file: ca_file.display().to_string(),
            bind_dn: SERVICE_DN.into(),
            bind_password_file: password_file.display().to_string(),
            user_base: BASE.into(),
            user_filter: None,
            user_group_dn: USERS.into(),
            admin_group_dn: Some(ADMINS.into()),
        }
    }
}

async fn serve<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut framed: Framed<S, LdapCodec>,
    dir: Arc<Mutex<Directory>>,
) {
    while let Some(Ok(msg)) = framed.next().await {
        let mut done_controls = Vec::new();
        let delay = dir.lock().unwrap().search_delay;
        if let (LdapOp::SearchRequest(_), Some(delay)) = (&msg.op, delay) {
            tokio::time::sleep(delay).await;
        }
        let replies: Vec<LdapOp> = match msg.op {
            LdapOp::BindRequest(bind) => {
                let LdapBindCred::Simple(password) = bind.cred else {
                    return;
                };
                let mut dir = dir.lock().unwrap();
                dir.binds.push(bind.dn.clone());
                if dir.silent_user_bind && bind.dn != SERVICE_DN {
                    continue;
                }
                let ok = (bind.dn == SERVICE_DN && password == SERVICE_PASSWORD)
                    || dir
                        .entries
                        .iter()
                        .any(|e| e.dn.eq_ignore_ascii_case(&bind.dn) && !password.is_empty() && e.password == password);
                let code = if ok {
                    LdapResultCode::Success
                } else {
                    LdapResultCode::InvalidCredentials
                };
                vec![LdapOp::BindResponse(LdapBindResponse {
                    res: done(code),
                    saslcreds: None,
                })]
            }
            LdapOp::SearchRequest(search) => {
                let mut dir = dir.lock().unwrap();
                dir.filters.push(search.filter.clone());
                if dir.silent_search {
                    continue;
                }
                let found: Vec<LdapOp> = dir
                    .entries
                    .iter()
                    .filter(|e| e.dn.to_ascii_lowercase().ends_with(&search.base.to_ascii_lowercase()))
                    .filter(|e| matches(e, &search.filter))
                    .map(|e| {
                        LdapOp::SearchResultEntry(LdapSearchResultEntry {
                            dn: e.dn.clone(),
                            attributes: e
                                .attrs
                                .iter()
                                .filter(|(k, _)| {
                                    dir.hidden
                                        .as_ref()
                                        .is_none_or(|(user, attr)| attr != *k || e.attrs["sAMAccountName"][0] != *user)
                                })
                                .map(|(k, v)| LdapPartialAttribute {
                                    atype: k.clone(),
                                    vals: v.iter().map(|s| s.as_bytes().to_vec()).collect(),
                                })
                                .collect(),
                        })
                    })
                    .collect();
                let paged = msg.ctrl.iter().find_map(|c| match c {
                    LdapControl::SimplePagedResults { size, cookie } => Some((*size as usize, cookie.clone())),
                    _ => None,
                });
                let max = dir.max_page.unwrap_or(usize::MAX);
                let (start, size): (usize, usize) = match &paged {
                    Some((size, cookie)) => (
                        std::str::from_utf8(cookie).unwrap().parse().unwrap_or(0),
                        max.min(*size),
                    ),
                    None => (0, max),
                };
                dir.pages += usize::from(paged.is_some());
                let end = found.len().min(start.saturating_add(size));
                let more = end < found.len();
                let code = if dir.fail_page_at == Some(start) {
                    LdapResultCode::Busy
                } else if more && paged.is_none() {
                    LdapResultCode::SizeLimitExceeded
                } else {
                    LdapResultCode::Success
                };
                if paged.is_some() && code == LdapResultCode::Success {
                    let cookie = if more { end.to_string() } else { String::new() };
                    done_controls.push(LdapControl::SimplePagedResults {
                        size: 0,
                        cookie: cookie.into_bytes(),
                    });
                }
                let mut out: Vec<LdapOp> = found.into_iter().skip(start).take(end - start).collect();
                out.push(LdapOp::SearchResultDone(done(code)));
                out
            }
            LdapOp::UnbindRequest => return,
            _ => return,
        };
        for op in replies {
            let ctrl = match &op {
                LdapOp::SearchResultDone(_) => std::mem::take(&mut done_controls),
                _ => Vec::new(),
            };
            if framed
                .send(LdapMsg {
                    msgid: msg.msgid,
                    op,
                    ctrl,
                })
                .await
                .is_err()
            {
                return;
            }
        }
    }
}

/// World + directory: alice (GUIDE user), bob (no GUIDE group), carol (GUIDE admin).
pub async fn setup(app: &Application) -> (World, TestLdap) {
    let world = World::new(app).await;
    let directory = TestLdap::start().await;
    {
        let mut dir = directory.dir.lock().unwrap();
        dir.add("alice", PASSWORD, &[USERS]);
        dir.add("bob", PASSWORD, &["cn=Other,ou=groups,dc=guide,dc=test"]);
        dir.add("carol", PASSWORD, &[USERS, ADMINS]);
    }
    let settings = directory.settings(&app::services::support::data_dir().join("ldap-test"));
    ldap::save_settings("console", settings).await.unwrap();
    (world, directory)
}

pub async fn user_id(name: &str) -> Option<String> {
    laravel::db::query!("SELECT id FROM users WHERE username = {name}")
        .scalar::<String>()
        .await
        .unwrap()
}

async fn audit_count(kind: &str) -> i64 {
    laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE type = {kind}")
        .scalar::<i64>()
        .await
        .unwrap()
        .unwrap_or(0)
}

#[laravel::test(app = node)]
async fn l01_directory_user_enrolls_and_signs_in(app: Application) {
    let (world, _directory) = setup(&app).await;
    let status = world.admin.get("/api/v1/admin/ldap").await;
    status.expect(200);
    assert_eq!(status.json()["enabled"], true);
    assert_eq!(status.json()["urlHost"], "localhost");
    assert_eq!(status.json()["mode"], "ldaps");
    let test = world.admin.post("/api/v1/admin/ldap/test", json!({})).await;
    test.expect(200);
    assert_eq!(test.json()["ok"], true);

    // Sync provisions the GUIDE-group members so an administrator can issue enrollment codes.
    let sync = world.admin.post("/api/v1/admin/ldap/sync", json!({})).await;
    sync.expect(200);
    assert_eq!(sync.json()["provisioned"], 2);
    let alice = user_id("alice").await.expect("alice provisioned");
    assert!(user_id("bob").await.is_none());
    assert!(world.admin.get("/api/v1/admin/ldap").await.json()["lastSyncAt"].is_string());

    // The real order: code → enroll with the directory password → approve → login.
    let (device, _keys, identity, fingerprint) = world.enroll_with_fingerprint(&alice, "alice").await;
    world.approve_with(&device, &fingerprint).await;
    let client = world.node.client(Some(&identity)).login("alice").await;
    let me = client.get("/api/v1/me").await;
    me.expect(200);
    assert_eq!(me.json()["displayName"], "alice Dizin");

    // No password is stored; the record maps the directory identity.
    #[derive(laravel::db::FromRow)]
    struct Row {
        password_hash: String,
        auth_source: String,
        ldap_guid: Option<String>,
    }
    let row = laravel::db::query!("SELECT password_hash, auth_source, ldap_guid FROM users WHERE id = {alice}")
        .select_one_as::<Row>()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.password_hash, ldap::NO_LOCAL_PASSWORD);
    assert_eq!(row.auth_source, "ldap");
    assert!(row.ldap_guid.is_some());
    assert!(
        audit_count("auth.ldap.login").await >= 2,
        "enroll and login both authenticate via LDAP"
    );
    // Neither DN nor password reaches the audit trail.
    let pattern = format!("%{PASSWORD}%");
    let leaked =
        laravel::db::query!("SELECT COUNT(*) FROM audit_events WHERE event LIKE '%dc=guide%' OR event LIKE {pattern}")
            .scalar::<i64>()
            .await
            .unwrap();
    assert_eq!(leaked, Some(0));
    let report = app::services::audit::verify(None).await.unwrap();
    assert!(report.ok(), "{:?}", report.problems);
}

#[laravel::test(app = node)]
async fn l02_wrong_password_is_indistinguishable_and_throttled(app: Application) {
    let (world, _directory) = setup(&app).await;
    world.admin.post("/api/v1/admin/ldap/sync", json!({})).await.expect(200);
    let anyone = world.node.client(Some(&world.admin_identity));
    let wrong = anyone
        .post(
            "/api/v1/auth/login",
            json!({"username": "alice", "password": "wrong password!"}),
        )
        .await;
    wrong.expect(401);
    let unknown = anyone
        .post(
            "/api/v1/auth/login",
            json!({"username": "nobody", "password": "wrong password!"}),
        )
        .await;
    unknown.expect(401);
    assert_eq!(wrong.code(), "invalid_credentials");
    assert_eq!(wrong.code(), unknown.code());
    let empty = anyone
        .post("/api/v1/auth/login", json!({"username": "alice", "password": ""}))
        .await;
    empty.expect(401);
    assert_eq!(audit_count("auth.ldap.denied").await, 3);
    // Same lockout as local accounts: 5 failures from one source lock it.
    for _ in 0..3 {
        anyone
            .post(
                "/api/v1/auth/login",
                json!({"username": "alice", "password": "wrong password!"}),
            )
            .await
            .expect(401);
    }
    let locked = anyone
        .post("/api/v1/auth/login", json!({"username": "alice", "password": PASSWORD}))
        .await;
    locked.expect(429);
}

#[laravel::test(app = node)]
async fn l03_user_outside_the_group_is_refused(app: Application) {
    let (world, directory) = setup(&app).await;
    let anyone = world.node.client(Some(&world.admin_identity));
    let refused = anyone
        .post("/api/v1/auth/login", json!({"username": "bob", "password": PASSWORD}))
        .await;
    refused.expect(401);
    assert_eq!(refused.code(), "invalid_credentials");
    assert!(user_id("bob").await.is_none(), "no local record for non-members");
    // bob's password was checked by the directory, then group membership refused him.
    assert!(
        directory
            .dir
            .lock()
            .unwrap()
            .binds
            .iter()
            .any(|dn| dn.starts_with("cn=bob,"))
    );
    let reason = laravel::db::query!(
        "SELECT COUNT(*) FROM audit_events WHERE type = 'auth.ldap.denied' AND event LIKE '%ldap_not_in_group%'"
    )
    .scalar::<i64>()
    .await
    .unwrap();
    assert_eq!(reason, Some(1));
}

#[laravel::test(app = node)]
async fn l04_admin_group_grants_admin_role_and_local_admin_is_kept(app: Application) {
    let (world, directory) = setup(&app).await;
    world.admin.post("/api/v1/admin/ldap/sync", json!({})).await.expect(200);
    let users = world.admin.get("/api/v1/admin/users").await.json();
    let roles = |name: &str| {
        users
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["username"] == name)
            .unwrap()["roles"]
            .clone()
    };
    assert_eq!(roles("carol"), json!(["ADMIN", "USER"]));
    assert_eq!(roles("alice"), json!(["USER"]));

    // The local recovery administrator cannot be demoted while only LDAP admins would remain.
    let admin = user_id("admin").await.unwrap();
    let demote = world
        .admin
        .patch(&format!("/api/v1/admin/users/{admin}"), json!({"roles": ["USER"]}))
        .await;
    demote.expect(409);
    assert_eq!(demote.code(), "last_local_admin");

    // A local account converted by an administrator is linked to its directory entry.
    let dave = world.user("dave").await;
    ldap::convert_to_ldap("console", &dave).await.unwrap();
    directory.dir.lock().unwrap().add("dave", PASSWORD, &[USERS]);
    world.admin.post("/api/v1/admin/ldap/sync", json!({})).await.expect(200);
    let linked = app::services::auth::find_user(&dave).await.unwrap().unwrap();
    assert_eq!(linked.status, "ACTIVE");
    assert!(linked.ldap_guid.is_some());
    assert_eq!(linked.password_hash, ldap::NO_LOCAL_PASSWORD);

    // Leaving the admin group removes the role on the next sync.
    directory.dir.lock().unwrap().set("carol", "memberOf", &[USERS]);
    let sync = world.admin.post("/api/v1/admin/ldap/sync", json!({})).await;
    sync.expect(200);
    assert_eq!(sync.json()["roleChanges"], 1);
    let carol = app::services::auth::find_user(&user_id("carol").await.unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(carol.roles(), vec![guide_contracts::Role::User]);

    // The last local administrator cannot become a directory account.
    let error = ldap::convert_to_ldap("console", &admin).await.unwrap_err();
    assert_eq!(error.code, "last_local_admin");
    // A directory login never takes over a local account with the same name.
    directory
        .dir
        .lock()
        .unwrap()
        .add("admin", "directory password", &[USERS, ADMINS]);
    let anyone = world.node.client(Some(&world.admin_identity));
    anyone
        .post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": "directory password"}),
        )
        .await
        .expect(401);
    anyone
        .post("/api/v1/auth/login", json!({"username": "admin", "password": PASSWORD}))
        .await
        .expect(200);
}

#[laravel::test(app = node)]
async fn l05_sync_closes_sessions_of_disabled_accounts(app: Application) {
    let (world, directory) = setup(&app).await;
    world.admin.post("/api/v1/admin/ldap/sync", json!({})).await.expect(200);
    let alice = user_id("alice").await.unwrap();
    let (device, _keys, identity, fingerprint) = world.enroll_with_fingerprint(&alice, "alice").await;
    world.approve_with(&device, &fingerprint).await;
    let client = world.node.client(Some(&identity)).login("alice").await;
    client.get("/api/v1/me").await.expect(200);

    // AD ACCOUNTDISABLE.
    directory
        .dir
        .lock()
        .unwrap()
        .set("alice", "userAccountControl", &["514"]);
    let report = ldap::sync().await.unwrap();
    assert_eq!(report.disabled, 1);
    let me = client.get("/api/v1/me").await;
    assert!(matches!(me.status, 401 | 403), "status {}", me.status);
    let user = app::services::auth::find_user(&alice).await.unwrap().unwrap();
    assert_eq!(user.status, "DISABLED");
    assert_eq!(audit_count("ldap.sync.disabled").await, 1);
    let open = laravel::db::query!("SELECT COUNT(*) FROM auth_sessions WHERE user_id = {alice} AND revoked_at IS NULL")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(open, Some(0));

    // An unreachable or empty directory disables nobody.
    directory.dir.lock().unwrap().entries.clear();
    assert!(ldap::sync().await.is_err());
    let carol = app::services::auth::find_user(&user_id("carol").await.unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(carol.status, "ACTIVE");
}

#[laravel::test(app = node)]
async fn l06_plain_ldap_is_refused_and_filters_are_escaped(app: Application) {
    let (world, directory) = setup(&app).await;
    let mut plain = directory.settings(&app::services::support::data_dir().join("ldap-test"));
    plain.url = format!("ldap://localhost:{}", directory.port);
    let error = ldap::save_settings("console", plain.clone()).await.unwrap_err();
    assert_eq!(error.code, "ldap_plaintext_refused");
    assert_eq!(ldap::validate(&plain).unwrap_err(), "ldap_plaintext_refused");
    plain.starttls = true;
    assert!(ldap::validate(&plain).is_ok(), "ldap:// with StartTLS is allowed");
    let mut odd = plain.clone();
    odd.url = "http://localhost".into();
    assert!(ldap::validate(&odd).is_err());
    // The ldaps settings are still in force.
    assert_eq!(world.admin.get("/api/v1/admin/ldap").await.json()["mode"], "ldaps");

    // "ali*" must not become a substring filter that finds alice.
    let anyone = world.node.client(Some(&world.admin_identity));
    for name in ["ali*", "*", "alice)(sAMAccountName=*", "x)(|(objectClass=*"] {
        anyone
            .post("/api/v1/auth/login", json!({"username": name, "password": PASSWORD}))
            .await
            .expect(401);
    }
    let dir = directory.dir.lock().unwrap();
    assert!(
        !dir.binds.iter().any(|dn| dn.starts_with("cn=alice,")),
        "no injected filter may reach alice's entry"
    );
    let user_filters: Vec<&LdapFilter> = dir.filters.iter().filter(|f| matches!(f, LdapFilter::And(_))).collect();
    assert!(user_filters.iter().any(|f| matches!(f, LdapFilter::And(parts) if parts.iter().any(|p| *p == LdapFilter::Equality("sAMAccountName".into(), "ali*".into())))));
    assert!(user_filters.iter().all(|f| match f {
        LdapFilter::And(parts) => parts.iter().all(|p| matches!(p, LdapFilter::Equality(_, _))),
        _ => true,
    }));
}

#[laravel::test(app = node)]
async fn l05_refresh_consults_the_directory(app: Application) {
    let (world, directory) = setup(&app).await;
    world.admin.post("/api/v1/admin/ldap/sync", json!({})).await.expect(200);
    let alice = user_id("alice").await.unwrap();
    let (device, _keys, identity, fingerprint) = world.enroll_with_fingerprint(&alice, "alice").await;
    world.approve_with(&device, &fingerprint).await;
    let client = world.node.client(Some(&identity));
    let login = client
        .post("/api/v1/auth/login", json!({"username": "alice", "password": PASSWORD}))
        .await;
    login.expect(200);
    let tokens: guide_contracts::TokenPair = serde_json::from_slice(&login.body).unwrap();
    let refreshed = client
        .post("/api/v1/auth/refresh", json!({"refreshToken": tokens.refresh_token}))
        .await;
    refreshed.expect(200);
    let tokens: guide_contracts::TokenPair = serde_json::from_slice(&refreshed.body).unwrap();

    // Removed from the GUIDE group: the next refresh is refused before any sync runs.
    directory.dir.lock().unwrap().set("alice", "memberOf", &[]);
    let refused = client
        .post("/api/v1/auth/refresh", json!({"refreshToken": tokens.refresh_token}))
        .await;
    refused.expect(401);
    let me = client.with_token(&tokens.access_token).get("/api/v1/me").await;
    assert!(matches!(me.status, 401 | 403), "status {}", me.status);
    assert_eq!(
        app::services::auth::find_user(&alice).await.unwrap().unwrap().status,
        "DISABLED"
    );
}

/// alice of the directory with an approved device; returns her member record and refresh token.
async fn directory_member(world: &World) -> (Member, String) {
    world.admin.post("/api/v1/admin/ldap/sync", json!({})).await.expect(200);
    let user_id = user_id("alice").await.unwrap();
    let (device_id, keys, identity, fingerprint) = world.enroll_with_fingerprint(&user_id, "alice").await;
    world.approve_with(&device_id, &fingerprint).await;
    let client = world.node.client(Some(&identity));
    let login = client
        .post("/api/v1/auth/login", json!({"username": "alice", "password": PASSWORD}))
        .await;
    login.expect(200);
    let tokens: guide_contracts::TokenPair = serde_json::from_slice(&login.body).unwrap();
    let member = Member {
        user_id,
        username: "alice".into(),
        device_id,
        keys,
        identity,
        client: client.with_token(&tokens.access_token),
    };
    (member, tokens.refresh_token)
}

/// A refresh refused by the directory stops the user's open transfers, like the sync and an
/// administrator's lock (F-17).
#[laravel::test(app = node)]
async fn a_refresh_refused_by_the_directory_fails_open_transfers(app: Application) {
    let (world, directory) = setup(&app).await;
    let dave = world.member("dave").await;
    let (alice, refresh) = directory_member(&world).await;
    let t = crate::transfers::create(&alice, &dave, 10).await;
    directory.dir.lock().unwrap().set("alice", "memberOf", &[]);
    alice
        .client
        .post("/api/v1/auth/refresh", json!({"refreshToken": refresh}))
        .await
        .expect(401);
    let seen = crate::transfers::show(&dave, t.transfer_id).await;
    assert_eq!(seen.state, guide_contracts::TransferState::Failed);
    assert_eq!(seen.reason.as_deref(), Some("USER_LOCKED"));
}

/// ldap3 applies a timeout to one operation only: a directory that answers the service bind and
/// then goes silent must not hang sign-in, refresh or the sync worker.
#[laravel::test(app = node)]
async fn a_directory_that_goes_silent_after_the_bind_times_out(app: Application) {
    let (world, directory) = setup(&app).await;
    let (alice, refresh) = directory_member(&world).await;
    app::testing::set_limits(app::testing::Limits {
        ldap: Some(Duration::from_millis(300)),
        ..Default::default()
    });
    let limit = Duration::from_secs(8);
    let login = json!({"username": "alice", "password": PASSWORD});

    directory.dir.lock().unwrap().silent_search = true;
    let sync = tokio::time::timeout(limit, ldap::sync()).await.expect("sync ends");
    assert_eq!(sync.unwrap_err().code, "ldap_unavailable");
    tokio::time::timeout(limit, alice.client.post("/api/v1/auth/login", login.clone()))
        .await
        .expect("sign-in ends")
        .expect(401);
    // An unreachable directory lets the refresh through (ADR 0005).
    tokio::time::timeout(
        limit,
        alice
            .client
            .post("/api/v1/auth/refresh", json!({"refreshToken": refresh})),
    )
    .await
    .expect("refresh ends")
    .expect(200);

    {
        let mut dir = directory.dir.lock().unwrap();
        dir.silent_search = false;
        dir.silent_user_bind = true;
    }
    tokio::time::timeout(limit, alice.client.post("/api/v1/auth/login", login))
        .await
        .expect("sign-in ends")
        .expect(401);
}

/// The directory is asked before the one-time token is spent: a client that gives up while the
/// directory is slow can retry with the same token instead of losing its session.
#[laravel::test(app = node)]
async fn a_refresh_abandoned_during_the_directory_check_can_be_retried(app: Application) {
    let (world, directory) = setup(&app).await;
    let (alice, refresh) = directory_member(&world).await;
    directory.dir.lock().unwrap().silent_search = true;
    let body = json!({"refreshToken": refresh});
    let abandoned = tokio::time::timeout(
        Duration::from_secs(2),
        alice.client.post("/api/v1/auth/refresh", body.clone()),
    )
    .await;
    assert!(abandoned.is_err(), "the directory is silent");
    directory.dir.lock().unwrap().silent_search = false;
    alice.client.post("/api/v1/auth/refresh", body).await.expect(200);
}

/// A sync without changes writes no user row.
#[laravel::test(app = node)]
async fn an_unchanged_sync_does_not_rewrite_users(app: Application) {
    let (world, directory) = setup(&app).await;
    world.admin.post("/api/v1/admin/ldap/sync", json!({})).await.expect(200);
    laravel::db::query!("UPDATE users SET updated_at = 1 WHERE auth_source = 'ldap'")
        .update()
        .await
        .unwrap();
    let stamp = async || {
        laravel::db::query!("SELECT updated_at FROM users WHERE username = 'alice'")
            .scalar::<i64>()
            .await
            .unwrap()
    };
    ldap::sync().await.unwrap();
    assert_eq!(stamp().await, Some(1));
    directory
        .dir
        .lock()
        .unwrap()
        .set("alice", "displayName", &["Alice Yeni"]);
    ldap::sync().await.unwrap();
    assert!(stamp().await > Some(1));
    let name = laravel::db::query!("SELECT display_name FROM users WHERE username = 'alice'")
        .scalar::<String>()
        .await
        .unwrap();
    assert_eq!(name.as_deref(), Some("Alice Yeni"));
}

/// A group larger than the directory's result limit (Active Directory: 1000) is read page by
/// page: every member is provisioned and someone who left is disabled.
#[laravel::test(app = node)]
async fn a_group_beyond_the_result_limit_syncs_page_by_page(app: Application) {
    let (world, directory) = setup(&app).await;
    {
        let mut dir = directory.dir.lock().unwrap();
        for n in 0..10 {
            dir.add(&format!("uye{n:02}"), PASSWORD, &[USERS]);
        }
        dir.max_page = Some(5);
    }
    let sync = world.admin.post("/api/v1/admin/ldap/sync", json!({})).await;
    sync.expect(200);
    assert_eq!(sync.json()["checked"], 12, "alice, carol and the ten members");
    assert_eq!(sync.json()["provisioned"], 12);
    assert_eq!(directory.dir.lock().unwrap().pages, 3);

    directory.dir.lock().unwrap().set("uye09", "memberOf", &[]);
    let sync = world.admin.post("/api/v1/admin/ldap/sync", json!({})).await;
    assert_eq!(sync.expect(200).json()["disabled"], 1);
    let left = app::services::auth::find_user(&user_id("uye09").await.unwrap()).await;
    assert_eq!(left.unwrap().unwrap().status, "DISABLED");
}

/// A list that breaks off after the first page is no synchronisation at all: nobody is disabled
/// because their page never arrived, and the failure is recorded.
#[laravel::test(app = node)]
async fn a_member_list_that_breaks_off_changes_nothing(app: Application) {
    let (world, directory) = setup(&app).await;
    {
        let mut dir = directory.dir.lock().unwrap();
        for n in 0..10 {
            dir.add(&format!("uye{n:02}"), PASSWORD, &[USERS]);
        }
    }
    world.admin.post("/api/v1/admin/ldap/sync", json!({})).await.expect(200);
    {
        let mut dir = directory.dir.lock().unwrap();
        dir.add("yeni", PASSWORD, &[USERS]);
        dir.max_page = Some(5);
        dir.fail_page_at = Some(5);
    }
    world.admin.post("/api/v1/admin/ldap/sync", json!({})).await.expect(503);
    let disabled = laravel::db::query!("SELECT COUNT(*) FROM users WHERE status != 'ACTIVE'")
        .scalar::<i64>()
        .await
        .unwrap();
    assert_eq!(disabled, Some(0));
    assert!(
        user_id("yeni").await.is_none(),
        "a partial list provisions nobody either"
    );
    let status = world.admin.get("/api/v1/admin/ldap").await.json();
    assert_eq!(status["lastErrorCode"], "ldap_search_failed");
}

/// Role and name of a directory account come from the directory: the API refuses to change them,
/// like the panel. Locking stays possible, and sending the current values is no change.
#[laravel::test(app = node)]
async fn the_api_does_not_change_the_role_of_a_directory_account(app: Application) {
    let (world, _directory) = setup(&app).await;
    world.admin.post("/api/v1/admin/ldap/sync", json!({})).await.expect(200);
    let alice = user_id("alice").await.unwrap();
    let path = format!("/api/v1/admin/users/{alice}");
    for patch in [
        json!({"roles": ["ADMIN", "USER"]}),
        json!({"displayName": "Başka Ad"}),
        json!({"roles": ["ADMIN", "USER"], "status": "LOCKED"}),
    ] {
        let refused = world.admin.patch(&path, patch).await;
        refused.expect(409);
        assert_eq!(refused.code(), "ldap_managed");
    }
    let row = app::services::auth::find_user(&alice).await.unwrap().unwrap();
    assert_eq!((row.roles.as_str(), row.status.as_str()), (r#"["USER"]"#, "ACTIVE"));
    world
        .admin
        .patch(&path, json!({"roles": ["USER"], "status": "LOCKED"}))
        .await
        .expect(200);
    let carol = user_id("carol").await.unwrap();
    world
        .admin
        .patch(
            &format!("/api/v1/admin/users/{carol}"),
            json!({"roles": ["USER", "ADMIN"]}),
        )
        .await
        .expect(200);
}

async fn status_of(id: &str) -> (String, String) {
    let user = app::services::auth::find_user(id).await.unwrap().unwrap();
    (user.status, user.username)
}

/// Somebody who leaves the GUIDE group and comes back signs in again with the same device; an
/// account an administrator closed stays closed, whatever the directory says.
#[laravel::test(app = node)]
async fn a_returning_person_is_reopened_but_an_administrators_lock_stays(app: Application) {
    let (world, directory) = setup(&app).await;
    let (alice, _) = directory_member(&world).await;
    let credentials = json!({"username": "alice", "password": PASSWORD});
    let login = async || alice.client.post("/api/v1/auth/login", credentials.clone()).await;
    let group = |groups: &[&str]| directory.dir.lock().unwrap().set("alice", "memberOf", groups);

    // Back at the next sync.
    group(&[]);
    assert_eq!(ldap::sync().await.unwrap().disabled, 1);
    login().await.expect(401);
    group(&[USERS]);
    ldap::sync().await.unwrap();
    assert_eq!(audit_count("ldap.user.reopen").await, 1);
    login().await.expect(200);

    // Back at sign-in, before any sync.
    group(&[]);
    ldap::sync().await.unwrap();
    group(&[USERS]);
    login().await.expect(200);
    assert_eq!(audit_count("ldap.user.reopen").await, 2);

    // Closed by an administrator, also while the directory had closed it already.
    for (closed_first, status) in [(false, "LOCKED"), (true, "DISABLED")] {
        if closed_first {
            group(&[]);
            ldap::sync().await.unwrap();
        }
        let path = format!("/api/v1/admin/users/{}", alice.user_id);
        world.admin.patch(&path, json!({"status": status})).await.expect(200);
        group(&[USERS]);
        ldap::sync().await.unwrap();
        login().await.expect(403);
        assert_eq!(status_of(&alice.user_id).await.0, status);
        world.admin.patch(&path, json!({"status": "ACTIVE"})).await.expect(200);
        login().await.expect(200);
    }

    // Closed before the reason was recorded: nobody knows by whom, so it stays closed.
    laravel::db::query!("UPDATE users SET status = 'DISABLED', disabled_by = NULL WHERE id = {alice.user_id}")
        .update()
        .await
        .unwrap();
    ldap::sync().await.unwrap();
    login().await.expect(403);
}

/// A new login name in the directory is the same person: the refresh finds them by identity and
/// the local name follows; a name already in use is left alone.
#[laravel::test(app = node)]
async fn a_renamed_person_keeps_the_session_and_gets_the_new_name(app: Application) {
    let (world, directory) = setup(&app).await;
    let (alice, refresh) = directory_member(&world).await;
    directory
        .dir
        .lock()
        .unwrap()
        .set("alice", "sAMAccountName", &["alice.yeni"]);
    alice
        .client
        .post("/api/v1/auth/refresh", json!({"refreshToken": refresh}))
        .await
        .expect(200);
    assert_eq!(
        status_of(&alice.user_id).await,
        ("ACTIVE".to_string(), "alice".to_string())
    );
    ldap::sync().await.unwrap();
    assert_eq!(status_of(&alice.user_id).await.1, "alice.yeni");
    assert_eq!(audit_count("ldap.user.rename").await, 1);

    directory
        .dir
        .lock()
        .unwrap()
        .set("alice.yeni", "sAMAccountName", &["admin"]);
    ldap::sync().await.unwrap();
    ldap::sync().await.unwrap();
    assert_eq!(
        status_of(&alice.user_id).await.1,
        "alice.yeni",
        "the local admin keeps the name"
    );
    assert_eq!(audit_count("ldap.user.rename").await, 2, "reported once");
}

/// The pass goes on when the request that started it ends (30 s limit), and a second one does not
/// start beside it.
#[laravel::test(app = node)]
async fn a_slow_directory_is_synced_after_the_request_has_ended(app: Application) {
    let (world, directory) = setup(&app).await;
    app::testing::set_limits(app::testing::Limits {
        ldap: Some(Duration::from_secs(50)),
        ..Default::default()
    });
    directory.dir.lock().unwrap().search_delay = Some(Duration::from_secs(35));
    let (response, second) = tokio::join!(world.admin.post("/api/v1/admin/ldap/sync", json!({})), async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        world.admin.post("/api/v1/admin/ldap/sync", json!({})).await
    });
    assert_ne!(response.status, 200, "the request does not wait for 35 seconds");
    second.expect(409);
    assert_eq!(second.code(), "ldap_sync_running");
    assert!(user_id("alice").await.is_none());
    for _ in 0..200 {
        if world.admin.get("/api/v1/admin/ldap").await.json()["lastSyncAt"].is_string() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(user_id("alice").await.is_some(), "the sync went on");
    directory.dir.lock().unwrap().search_delay = None;
    ldap::sync().await.unwrap();
}

/// Closing many accounts at once is carried out, but not silently.
#[laravel::test(app = node)]
async fn a_mass_disable_is_reported(app: Application) {
    let (world, directory) = setup(&app).await;
    let names: Vec<String> = (0..6).map(|n| format!("uye{n}")).collect();
    for name in &names {
        directory.dir.lock().unwrap().add(name, PASSWORD, &[USERS]);
    }
    ldap::sync().await.unwrap();
    for name in &names {
        directory.dir.lock().unwrap().set(name, "memberOf", &[]);
    }
    assert_eq!(ldap::sync().await.unwrap().disabled, 6);
    assert_eq!(audit_count("ldap.sync.mass_disable").await, 1);
    let code = async || world.admin.get("/api/v1/admin/ldap").await.json()["lastErrorCode"].clone();
    assert_eq!(code().await, "ldap_mass_disable");
    ldap::sync().await.unwrap();
    assert_eq!(code().await, json!(null));
}

/// The connection test shows what a sync would see.
#[laravel::test(app = node)]
async fn the_connection_test_counts_the_group_and_warns_when_it_is_empty(app: Application) {
    let (world, directory) = setup(&app).await;
    let test = async || world.admin.post("/api/v1/admin/ldap/test", json!({})).await.json();
    let full = test().await;
    assert_eq!(full["groupFound"], true);
    assert_eq!(full["memberCount"], 2);
    assert!(full.get("errorCode").is_none());

    for name in ["alice", "carol"] {
        directory.dir.lock().unwrap().set(name, "memberOf", &[]);
    }
    let missing = test().await;
    assert_eq!(missing["ok"], true, "the connection itself works");
    assert_eq!(missing["groupFound"], false);
    assert_eq!(missing["memberCount"], 0);
    assert_eq!(missing["errorCode"], "ldap_group_empty");

    directory.dir.lock().unwrap().entries.push(Entry {
        dn: USERS.into(),
        password: String::new(),
        attrs: HashMap::from([("objectClass".into(), vec!["group".into()])]),
    });
    let empty = test().await;
    assert_eq!(empty["groupFound"], true);
    assert_eq!(empty["errorCode"], "ldap_group_empty");
}

/// Without a valid code an enrollment never reaches the directory, and with one the password is
/// tried only on the code's owner.
#[laravel::test(app = node)]
async fn enrollment_binds_only_for_the_owner_of_a_valid_code(app: Application) {
    let (world, directory) = setup(&app).await;
    ldap::sync().await.unwrap();
    let alice = user_id("alice").await.unwrap();
    let identity = world.pki.identity("laptop");
    let seen = || {
        let dir = directory.dir.lock().unwrap();
        (dir.binds.len(), dir.filters.len())
    };
    let before = seen();
    for (code, name) in [("AAAABBBBCCCC", "alice"), ("AAAABBBBCCCC", "nobody"), ("", "alice")] {
        let refused = crate::identity::try_enroll(&world, &identity, code, name, PASSWORD).await;
        refused.expect(403);
        assert_eq!(refused.code(), "invalid_code");
    }
    assert_eq!(seen(), before, "no connection to the directory");

    let code = crate::identity::enrollment_code(&world, &alice).await;
    let user_binds = || {
        let dir = directory.dir.lock().unwrap();
        dir.binds.iter().filter(|dn| *dn != SERVICE_DN).count()
    };
    // bob is known only to the directory; carol has a record of her own.
    for name in ["bob", "carol"] {
        let refused = crate::identity::try_enroll(&world, &identity, &code, name, PASSWORD).await;
        refused.expect(403);
        assert_eq!(refused.code(), "invalid_code");
    }
    assert_eq!(user_binds(), 0, "nobody else's password is tried");
    // The directory ignores case, and so does the code.
    crate::identity::try_enroll(&world, &identity, &code, "Alice", PASSWORD)
        .await
        .expect(202);
}

/// Every spelling of a name leads to the same account, so they share its attempts.
#[laravel::test(app = node)]
async fn spellings_the_directory_equates_share_one_limit(app: Application) {
    let (world, directory) = setup(&app).await;
    let anyone = world.node.client(Some(&world.admin_identity));
    let attempt = async |name: &str| {
        anyone
            .post(
                "/api/v1/auth/login",
                json!({"username": name, "password": "wrong password!"}),
            )
            .await
    };
    for name in ["alice", "ALICE", "Alice", "aLICE", "alicE"] {
        attempt(name).await.expect(401);
    }
    attempt("ALIce").await.expect(429);
    // A second login attribute value: another counter by name, the same account in the directory.
    directory
        .dir
        .lock()
        .unwrap()
        .set("alice", "sAMAccountName", &["alice", "alice.dizin"]);
    let binds = || {
        directory
            .dir
            .lock()
            .unwrap()
            .binds
            .iter()
            .filter(|dn| dn.starts_with("cn=alice,"))
            .count()
    };
    let before = binds();
    assert_eq!(before, 5);
    attempt("alice.dizin").await.expect(401);
    assert_eq!(binds(), before, "refused before the bind");
}

/// The configured filter decides who may sign in; on OpenLDAP it is the only sign of a closed
/// account. Finding the person by identity must not go around it, at refresh or at sync.
#[laravel::test(app = node)]
async fn an_account_the_filter_excludes_is_closed_and_stays_closed(app: Application) {
    let (world, directory) = setup(&app).await;
    let mut settings = directory.settings(&app::services::support::data_dir().join("ldap-test"));
    settings.user_filter = Some("(&(sAMAccountName={username})(accountStatus=active))".into());
    ldap::save_settings("console", settings).await.unwrap();
    let state = |name: &str, value: &str| directory.dir.lock().unwrap().set(name, "accountStatus", &[value]);
    state("alice", "active");
    state("carol", "active");
    let (alice, refresh) = directory_member(&world).await;
    // Renamed and still active: found by identity.
    directory
        .dir
        .lock()
        .unwrap()
        .set("alice", "sAMAccountName", &["alice.yeni"]);
    let refreshed = alice
        .client
        .post("/api/v1/auth/refresh", json!({"refreshToken": refresh}))
        .await;
    refreshed.expect(200);
    let refresh = refreshed.json()["refreshToken"].clone();

    state("alice.yeni", "closed");
    alice
        .client
        .post("/api/v1/auth/refresh", json!({"refreshToken": refresh}))
        .await
        .expect(401);
    assert_eq!(status_of(&alice.user_id).await.0, "DISABLED");
    // Still a member of the group, but nobody who could sign in.
    ldap::sync().await.unwrap();
    assert_eq!(status_of(&alice.user_id).await.0, "DISABLED");

    state("alice.yeni", "active");
    ldap::sync().await.unwrap();
    assert_eq!(status_of(&alice.user_id).await.0, "ACTIVE");
}

/// An account converted before its owner was in the GUIDE group is closed by the sync. When the
/// person joins, the first contact links and opens it.
#[laravel::test(app = node)]
async fn a_converted_account_opens_when_its_owner_joins(app: Application) {
    let (world, directory) = setup(&app).await;
    for (name, by_sync) in [("dave", true), ("erin", false)] {
        let id = world.user(name).await;
        ldap::convert_to_ldap("console", &id).await.unwrap();
        ldap::sync().await.unwrap();
        assert_eq!(status_of(&id).await.0, "DISABLED");
        directory.dir.lock().unwrap().add(name, PASSWORD, &[USERS]);
        if by_sync {
            ldap::sync().await.unwrap();
        } else {
            // The password is right; only this certificate is not theirs.
            let anyone = world.node.client(Some(&world.admin_identity));
            let login = anyone
                .post("/api/v1/auth/login", json!({"username": name, "password": PASSWORD}))
                .await;
            assert_eq!(login.code(), "device_not_allowed");
        }
        assert_eq!(status_of(&id).await.0, "ACTIVE", "{name}");
    }
}

/// The directory lists a member but hides who it is: nobody missing from the list is closed in that
/// pass, and the pass says so. An account the directory itself shows as closed still is.
#[laravel::test(app = node)]
async fn an_unreadable_member_closes_nobody(app: Application) {
    let (world, directory) = setup(&app).await;
    let dave = world.member("dave").await;
    let (alice, refresh) = directory_member(&world).await;
    let carol = user_id("carol").await.unwrap();
    let t = crate::transfers::create(&alice, &dave, 10).await;
    let set = |name: &str, attr: &str, values: &[&str]| directory.dir.lock().unwrap().set(name, attr, values);

    for attr in ["entryUUID", "memberOf"] {
        // Hidden attributes are missing from the entry the search still finds.
        directory.dir.lock().unwrap().hidden = Some(("alice".into(), attr.into()));
        let report = world.admin.post("/api/v1/admin/ldap/sync", json!({})).await;
        assert_eq!(report.expect(200).json()["disabled"], 0, "{attr}");
        assert_eq!(status_of(&alice.user_id).await.0, "ACTIVE", "{attr}");
        assert_eq!(report.json()["unreadable"], 1, "{attr}");
        let status = world.admin.get("/api/v1/admin/ldap").await.json();
        assert_eq!(status["lastErrorCode"], "ldap_sync_incomplete");
        assert!(status["lastSyncAt"].is_string());
    }
    directory.dir.lock().unwrap().hidden = Some(("alice".into(), "entryUUID".into()));
    alice
        .client
        .post("/api/v1/auth/refresh", json!({"refreshToken": refresh}))
        .await
        .expect(200);
    let seen = crate::transfers::show(&dave, t.transfer_id).await;
    assert_eq!(seen.state, guide_contracts::TransferState::Preparing);

    set("carol", "userAccountControl", &["514"]);
    ldap::sync().await.unwrap();
    assert_eq!(status_of(&carol).await.0, "DISABLED");
    assert_eq!(status_of(&alice.user_id).await.0, "ACTIVE");

    // Readable again: the next pass works as before.
    directory.dir.lock().unwrap().hidden = None;
    set("alice", "memberOf", &[]);
    ldap::sync().await.unwrap();
    assert_eq!(status_of(&alice.user_id).await.0, "DISABLED");
    let status = world.admin.get("/api/v1/admin/ldap").await.json();
    assert_eq!(status["lastErrorCode"], json!(null));
}
