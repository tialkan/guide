//! Administrator API client (admin browser certificate over mTLS + password login).

use std::sync::Arc;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};

use crate::edge::Edge;
use crate::{Ctx, R};

pub struct Admin {
    http: reqwest::Client,
    base: String,
    password: String,
    token: tokio::sync::Mutex<String>,
}

pub struct Resp {
    pub status: u16,
    pub body: Value,
}

pub fn http_client(edge: &Edge, with_admin_cert: bool) -> R<reqwest::Client> {
    let ca = std::fs::read(edge.ca_cert()).ctx("ca")?;
    let roots = guide_client::tls::load_ca(&ca).map_err(|e| e.to_string())?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ctx("tls")?
        .with_root_certificates(roots);
    let cfg = if with_admin_cert {
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(edge.admin_cert())
            .ctx("admin.crt")?
            .collect::<Result<_, _>>()
            .ctx("admin.crt")?;
        let key = PrivateKeyDer::from_pem_file(edge.admin_key()).ctx("admin.key")?;
        b.with_client_auth_cert(chain, key).ctx("admin tls")?
    } else {
        b.with_no_client_auth()
    };
    reqwest::Client::builder()
        .tls_backend_preconfigured(cfg)
        .https_only(true)
        .no_proxy()
        .build()
        .ctx("http")
}

impl Admin {
    pub async fn login(edge: &Edge) -> R<Self> {
        let http = http_client(edge, true)?;
        let base = format!("{}/api/v1", edge.url());
        let password = edge.admin_password.clone();
        let token = Self::token(&http, &base, &password).await?.into();
        Ok(Self {
            http,
            base,
            password,
            token,
        })
    }

    async fn token(http: &reqwest::Client, base: &str, password: &str) -> R<String> {
        let r = http
            .post(format!("{base}/auth/login"))
            .json(&json!({"username": "admin", "password": password}))
            .send()
            .await
            .ctx("admin login")?;
        let st = r.status().as_u16();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        if st != 200 {
            return Err(format!("admin login {st}: {v}"));
        }
        Ok(v["accessToken"].as_str().ok_or("accessToken yok")?.to_owned())
    }

    /// The token lives ten minutes and a run on a busy machine takes longer: log in again then.
    pub async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> R<Resp> {
        let mut token = self.token.lock().await;
        let r = self.send(&method, path, &body, &token).await?;
        if r.status != 401 || r.body["code"] != "token_expired" {
            return Ok(r);
        }
        *token = Self::token(&self.http, &self.base, &self.password).await?;
        self.send(&method, path, &body, &token).await
    }

    async fn send(&self, method: &reqwest::Method, path: &str, body: &Option<Value>, token: &str) -> R<Resp> {
        let mut rb = self
            .http
            .request(method.clone(), format!("{}{path}", self.base))
            .bearer_auth(token);
        if let Some(b) = body {
            rb = rb.json(b);
        }
        let r = rb.send().await.ctx(path)?;
        let status = r.status().as_u16();
        let body = r.json().await.unwrap_or(Value::Null);
        Ok(Resp { status, body })
    }

    pub async fn expect(&self, method: reqwest::Method, path: &str, body: Option<Value>, want: u16) -> R<Value> {
        let r = self.call(method, path, body).await?;
        if r.status != want {
            return Err(format!("{path}: beklenen {want}, gelen {} {}", r.status, r.body));
        }
        Ok(r.body)
    }

    pub async fn create_user(&self, username: &str, password: &str) -> R<String> {
        let v = self
            .expect(
                reqwest::Method::POST,
                "/admin/users",
                Some(json!({"username": username, "displayName": username, "password": password, "roles": ["USER"]})),
                201,
            )
            .await?;
        v["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "kullanıcı id yok".into())
    }

    pub async fn enrollment_code(&self, user_id: &str) -> R<String> {
        let v = self
            .expect(
                reqwest::Method::POST,
                "/admin/enrollments",
                Some(json!({"userId": user_id})),
                201,
            )
            .await?;
        v["code"].as_str().map(str::to_owned).ok_or_else(|| "kod yok".into())
    }

    /// F-01: approval carries the key fingerprint. The harness plays the administrator who reads it
    /// from the device list (the panel shows it) and compares it with the device's screen.
    pub async fn approve(&self, device_id: &str) -> R<()> {
        let devices = self.expect(reqwest::Method::GET, "/admin/devices", None, 200).await?;
        let fingerprint = devices
            .as_array()
            .and_then(|list| list.iter().find(|d| d["id"] == device_id))
            .and_then(|d| d["keyFingerprint"].as_str())
            .ok_or_else(|| format!("cihaz listesinde {device_id} parmak izi yok"))?
            .to_owned();
        let body = json!({"action": "approve", "keyFingerprint": fingerprint});
        self.expect(
            reqwest::Method::PATCH,
            &format!("/admin/devices/{device_id}"),
            Some(body),
            200,
        )
        .await
        .map(|_| ())
    }

    pub async fn device_fingerprint(&self, device_id: &str) -> R<String> {
        let devices = self.expect(reqwest::Method::GET, "/admin/devices", None, 200).await?;
        devices
            .as_array()
            .and_then(|list| list.iter().find(|d| d["id"] == device_id))
            .and_then(|d| d["keyFingerprint"].as_str())
            .map(str::to_owned)
            .ok_or_else(|| format!("cihaz listesinde {device_id} parmak izi yok"))
    }

    pub async fn dashboard(&self) -> R<Value> {
        self.expect(reqwest::Method::GET, "/admin/dashboard", None, 200).await
    }
}
