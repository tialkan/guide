//! Real-network harness: a GUIDE edge on 127.0.0.1 over rustls TLS 1.3 with client certificates,
//! and a small HTTP/1.1 client speaking to it.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use app::services::identity;
use axum::body::Bytes;
use guide_contracts::{ChallengeView, EnrollRequest, TokenPair};
use guide_crypto::DeviceKeys;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use laravel::Application;
use laravel::testing::prelude::*;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub const PASSWORD: &str = "correct horse battery";

pub struct Pki {
    /// Legacy/manual-flow CA: signs the server certificate and the CSRs of `identity`.
    pub ca: guide_pki::Ca,
    /// ADR 0005: offline root and the edge's constrained issuing CA under it.
    pub root: guide_pki::Ca,
    pub issuing: guide_pki::IssuingCa,
}

impl Pki {
    pub fn new() -> Self {
        let root = guide_pki::Ca::generate_root("GUIDE Test Root").unwrap();
        let issuing = root
            .issue_intermediate("GUIDE Test Issuing CA", &["guide.test"], 365)
            .unwrap();
        Self {
            ca: guide_pki::Ca::generate("GUIDE Test CA").unwrap(),
            root,
            issuing,
        }
    }

    /// Install the issuing CA where a non-production edge looks for it (`<data>/keys`).
    pub fn install_issuing_ca(&self) {
        let keys = app::services::support::data_dir().join("keys");
        let (cert, key) = (keys.join("issuing-ca.crt"), keys.join("issuing-ca.key"));
        if !key.exists() {
            self.issuing.save(&cert, &key).unwrap();
        }
    }

    pub fn identity(&self, label: &str) -> Identity {
        let (csr, key) = guide_pki::device_csr(label).unwrap();
        let cert = self.ca.sign_device_csr(&csr, label).unwrap();
        let fingerprint = guide_pki::fingerprint_pem(&cert).unwrap();
        Identity { cert, key, fingerprint }
    }
}

#[derive(Clone)]
pub struct Identity {
    pub cert: String,
    pub key: String,
    pub fingerprint: String,
}

pub struct Node {
    pub addr: SocketAddr,
    pub ca_pem: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl Node {
    /// Serve `app` over TLS 1.3 exactly as `serve` does (same router, same listener code).
    pub async fn start(app: &Application, pki: &Pki) -> Node {
        let (cert, key) = pki.ca.issue_server(guide_pki::DEFAULT_SERVER_NAMES).unwrap();
        app.boot().await.unwrap();
        pki.install_issuing_ca();
        let config = app::edge::node_tls(&cert, &key, &pki.ca.cert_pem).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let router = app.clone().into_router();
        let task = laravel::task::spawn(async move {
            app::edge::serve(router, listener, config, async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
        });
        Node {
            addr,
            ca_pem: pki.ca.cert_pem.clone(),
            stop: Some(stop),
            task,
        }
    }

    pub async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = (&mut self.task).await;
    }

    pub fn client(&self, identity: Option<&Identity>) -> Client {
        let config =
            guide_pki::client_config(&self.ca_pem, identity.map(|i| (i.cert.as_str(), i.key.as_str()))).unwrap();
        Client {
            addr: self.addr,
            config,
            token: None,
        }
    }
}

/// `guide-edge` as its own process, without the environment of the test run.
pub fn edge_command(dir: &std::path::Path, envs: &[(&str, &str)], args: &[&str]) -> std::process::Command {
    std::fs::create_dir_all(dir).unwrap();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_guide-edge"));
    command
        .args(args)
        .env_clear()
        .current_dir(dir)
        .env("APP_ENV", "local")
        .env("LOG_CHANNEL", "stderr")
        .env(
            "DATABASE_URL",
            format!(
                "sqlite://{}/guide.sqlite?mode=rwc&journal_mode=wal&synchronous=full&busy_timeout=5000",
                dir.display()
            ),
        )
        .env("GUIDE_DATA_DIR", dir)
        .env("GUIDE_NODE_ID", "test-node")
        .env("GUIDE_MIN_FREE_PERCENT", "0")
        .envs(envs.iter().copied());
    command
}

/// A running `guide-edge serve` on the data directory of the current test node.
pub struct EdgeProcess {
    pub addr: SocketAddr,
    child: std::process::Child,
}

impl EdgeProcess {
    pub async fn start(pki: &Pki) -> EdgeProcess {
        let dir = app::services::support::data_dir();
        let (cert, key) = pki.ca.issue_server(guide_pki::DEFAULT_SERVER_NAMES).unwrap();
        for (name, pem) in [
            ("server.crt", &cert),
            ("server.key", &key),
            ("ca.crt", &pki.ca.cert_pem),
        ] {
            guide_pki::write_file(&dir.join("pki").join(name), pem.as_bytes(), 0o600).unwrap();
        }
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let child = edge_command(&dir, &[], &["serve", "--listen", &addr.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut edge = EdgeProcess { addr, child };
        for _ in 0..600 {
            if TcpStream::connect(addr).await.is_ok() {
                return edge;
            }
            assert!(edge.child.try_wait().unwrap().is_none(), "serve exited");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("serve does not listen");
    }

    /// The member's client, pointed at this process.
    pub fn move_here(&self, member: &mut Member) {
        member.client.addr = self.addr;
    }

    pub fn terminate(&self) {
        // SAFETY: signals the child this struct started and still owns.
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) }, 0);
    }

    pub async fn wait(&mut self) -> std::process::ExitStatus {
        for _ in 0..300 {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("serve does not stop");
    }
}

impl Drop for EdgeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Clone)]
pub struct Client {
    pub addr: SocketAddr,
    pub config: Arc<rustls::ClientConfig>,
    pub token: Option<String>,
}

pub struct Resp {
    pub status: u16,
    pub headers: hyper::HeaderMap,
    pub body: Bytes,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    #[track_caller]
    pub fn expect(&self, status: u16) -> &Self {
        assert_eq!(
            self.status,
            status,
            "unexpected status, body: {}",
            String::from_utf8_lossy(&self.body)
        );
        self
    }
    pub fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_string()
    }
}

impl Client {
    pub fn with_token(&self, token: &str) -> Client {
        Client {
            token: Some(token.into()),
            ..self.clone()
        }
    }

    pub async fn connect(&self) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(self.addr).await?;
        TlsConnector::from(self.config.clone())
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
    }

    pub async fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Vec<u8>) -> Resp {
        let tls = self.connect().await.expect("TLS connect");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
        tokio::spawn(conn);
        let mut request = Request::builder().method(method).uri(path).header("host", "localhost");
        if let Some(token) = &self.token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request
            .header("content-length", body.len())
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let response = tokio::time::timeout(std::time::Duration::from_secs(60), sender.send_request(request))
            .await
            .unwrap_or_else(|_| panic!("{method} {path} timed out"))
            .unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Resp { status, headers, body }
    }

    pub async fn get(&self, path: &str) -> Resp {
        self.send("GET", path, &[], Vec::new()).await
    }

    pub async fn post(&self, path: &str, body: Value) -> Resp {
        self.send(
            "POST",
            path,
            &[("content-type", "application/json")],
            body.to_string().into_bytes(),
        )
        .await
    }

    pub async fn put_json(&self, path: &str, body: &impl serde::Serialize) -> Resp {
        self.send(
            "PUT",
            path,
            &[("content-type", "application/json")],
            serde_json::to_vec(body).unwrap(),
        )
        .await
    }

    pub async fn patch(&self, path: &str, body: Value) -> Resp {
        self.send(
            "PATCH",
            path,
            &[("content-type", "application/json")],
            body.to_string().into_bytes(),
        )
        .await
    }

    pub async fn login(&self, username: &str) -> Client {
        let response = self
            .post(
                "/api/v1/auth/login",
                json!({"username": username, "password": PASSWORD}),
            )
            .await;
        response.expect(200);
        let tokens: TokenPair = serde_json::from_slice(&response.body).unwrap();
        self.with_token(&tokens.access_token)
    }
}

/// A user with an enrolled, approved device and a logged-in client.
pub struct Member {
    pub user_id: String,
    pub username: String,
    pub device_id: String,
    pub keys: DeviceKeys,
    pub identity: Identity,
    pub client: Client,
}

/// World: one node, its admin, and helpers to create members.
pub struct World {
    pub pki: Pki,
    pub node: Node,
    pub admin_identity: Identity,
    pub admin: Client,
}

impl World {
    pub async fn new(app: &Application) -> World {
        migrate(app).await;
        let pki = Pki::new();
        let node = Node::start(app, &pki).await;
        let admin_identity = pki.identity("admin-browser");
        identity::create_first_admin(
            "admin",
            "Yönetici",
            PASSWORD.into(),
            Some(admin_identity.fingerprint.clone()),
        )
        .await
        .unwrap();
        let admin = node.client(Some(&admin_identity)).login("admin").await;
        World {
            pki,
            node,
            admin_identity,
            admin,
        }
    }

    pub async fn user(&self, username: &str) -> String {
        let response = self
            .admin
            .post(
                "/api/v1/admin/users",
                json!({"username": username, "displayName": username, "password": PASSWORD, "roles": ["USER"]}),
            )
            .await;
        response.expect(201);
        response.json()["id"].as_str().unwrap().to_string()
    }

    /// Enroll a device for `user_id` (client role, real keys and proof) without approving it.
    pub async fn enroll(&self, user_id: &str, username: &str) -> (String, DeviceKeys, Identity) {
        let (device, keys, identity, _) = self.enroll_with_fingerprint(user_id, username).await;
        (device, keys, identity)
    }

    /// As `enroll`, also returning the key fingerprint the device reported (compared out of band).
    pub async fn enroll_with_fingerprint(
        &self,
        user_id: &str,
        username: &str,
    ) -> (String, DeviceKeys, Identity, String) {
        let code = self
            .admin
            .post("/api/v1/admin/enrollments", json!({"userId": user_id}))
            .await;
        code.expect(201);
        let code = code.json()["code"].as_str().unwrap().to_string();
        let identity = self.pki.identity(&format!("{username}-laptop"));
        let device = self.node.client(Some(&identity));
        // RSA generation is slow on a loaded machine: before the challenge, which expires.
        let keys = DeviceKeys::generate();
        let challenge = device.post("/api/v1/devices/challenge", json!({})).await;
        challenge.expect(201);
        let challenge: ChallengeView = serde_json::from_slice(&challenge.body).unwrap();
        let proof =
            keys.sign(&guide_crypto::enroll_challenge_bytes(&challenge.challenge, &identity.fingerprint).unwrap());
        let request = EnrollRequest {
            code,
            username: username.into(),
            password: PASSWORD.into(),
            device_name: format!("{username}-laptop"),
            sign_public_key: keys.sign_public_b64(),
            wrap_public_key: keys.wrap_public_b64(),
            challenge_id: challenge.challenge_id,
            challenge_signature: proof,
            csr: None,
        };
        let enrolled = device
            .post("/api/v1/devices/enroll", serde_json::to_value(&request).unwrap())
            .await;
        enrolled.expect(202);
        assert_eq!(enrolled.json()["status"], "PENDING");
        // The administrator compares the device's own fingerprint with the one the edge shows.
        let local = guide_crypto::key_fingerprint(&keys.sign_public_b64(), &keys.wrap_public_b64()).unwrap();
        assert_eq!(enrolled.json()["keyFingerprint"], local);
        (
            enrolled.json()["deviceId"].as_str().unwrap().to_string(),
            keys,
            identity,
            local,
        )
    }

    /// Approve with the fingerprint computed from the device's real keys (F-01).
    pub async fn approve_with(&self, device_id: &str, fingerprint: &str) {
        self.admin
            .patch(
                &format!("/api/v1/admin/devices/{device_id}"),
                json!({"action": "approve", "keyFingerprint": fingerprint}),
            )
            .await
            .expect(200);
    }

    pub async fn member(&self, username: &str) -> Member {
        let user_id = self.user(username).await;
        let (device_id, keys, identity, fingerprint) = self.enroll_with_fingerprint(&user_id, username).await;
        self.approve_with(&device_id, &fingerprint).await;
        let client = self.node.client(Some(&identity)).login(username).await;
        Member {
            user_id,
            username: username.into(),
            device_id,
            keys,
            identity,
            client,
        }
    }
}

pub async fn migrate(app: &Application) {
    app.command("migrate --force").await.assert_successful();
}
