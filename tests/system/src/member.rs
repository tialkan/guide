//! Client profiles driven through the guide-client library: CSR → lab CA → enroll → approve → login.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use guide_client::{Guide, KeyStore, Profile, Progress};

use crate::admin::Admin;
use crate::edge::Edge;
use crate::keystore::FileKeyStore;
use crate::{Ctx, R};

pub fn clients_root(run_root: &Path) -> PathBuf {
    run_root.join("clients")
}

pub fn store_for(clients: &Path, name: &str) -> R<Arc<dyn KeyStore>> {
    Ok(Arc::new(
        FileKeyStore::new(clients.join("keystores").join(name)).ctx("keystore")?,
    ))
}

pub type Log = Arc<Mutex<Vec<String>>>;

/// Open an existing profile (session restored from the stored refresh token).
pub async fn open(clients: &Path, name: &str, log: Option<Log>) -> R<Guide> {
    let p = Profile::open_in(clients, name).map_err(|e| e.to_string())?;
    let g = Guide::open(p, store_for(clients, name)?)
        .await
        .map_err(|e| e.to_string())?;
    Ok(match log {
        Some(l) => g.with_progress(Arc::new(move |p: &Progress| l.lock().unwrap().push(format!("{p:?}")))),
        None => g,
    })
}

pub struct Member {
    pub name: String,
    pub user_id: String,
    pub device_id: uuid::Uuid,
    pub password: String,
}

/// Full T02 client path for one user (ADR 0005): keys + TLS key + CSR on the device, enroll with
/// the CSR (no client certificate), login refused while pending, the administrator compares the
/// fingerprint shown by the device with the panel list and approves, the client polls with its
/// poll secret, installs leaf + issuing CA and signs in.
pub async fn create(edge: &mut Edge, admin: &Admin, clients: &Path, name: &str, steps: &mut Vec<String>) -> R<Member> {
    let password = crate::util::random_secret();
    let user_id = admin.create_user(name, &password).await?;
    steps.push(format!("{name}: kullanıcı açıldı"));
    enroll_device(edge, admin, clients, name, name, &user_id, &password, steps).await
}

/// Enroll one more device (its own profile `profile`) for an existing user.
#[allow(clippy::too_many_arguments)]
pub async fn enroll_device(
    edge: &mut Edge,
    admin: &Admin,
    clients: &Path,
    profile_name: &str,
    name: &str,
    user_id: &str,
    password: &str,
    steps: &mut Vec<String>,
) -> R<Member> {
    let (user_id, password) = (user_id.to_string(), password.to_string());
    let profile = Profile::open_in(clients, profile_name).map_err(|e| e.to_string())?;
    Guide::init(&profile, &edge.url(), &edge.ca_cert()).map_err(|e| e.to_string())?;
    let store = store_for(clients, profile_name)?;
    let code = admin.enrollment_code(&user_id).await?;
    let mut g = Guide::open(profile, store).await.map_err(|e| e.to_string())?;
    let r = g
        .enroll_csr(&code, name, &password, &format!("{profile_name}-laptop"))
        .await
        .ctx("enroll (CSR)")?;
    let device = r.device_id.clone();
    steps.push(format!(
        "{name}: CSR ile kayıt durum={} enrollmentId={} pollSecret {}",
        r.status,
        r.enrollment_id.as_deref().unwrap_or("-"),
        if r.poll_secret.is_some() { "KeyStore'da" } else { "YOK" }
    ));
    if g.profile.cert_path().exists() {
        return Err(format!("{name}: onaydan önce sertifika dosyası oluştu"));
    }
    match g.poll_enrollment().await.ctx("yoklama")? {
        guide_contracts::EnrollmentState::Pending => steps.push(format!("{name}: yoklama → PENDING")),
        other => return Err(format!("{name}: onaydan önce yoklama {other:?}")),
    }
    match g.login(name, &password).await {
        Err(e) => steps.push(format!("{name}: onay öncesi giriş reddedildi ({})", e.code())),
        Ok(_) => return Err(format!("{name}: onay beklemedeki cihazla giriş KABUL edildi")),
    }
    let shown = g.device_fingerprint().map_err(|e| e.to_string())?;
    let listed = admin.device_fingerprint(&device).await?;
    if shown != listed {
        return Err(format!("{name}: cihaz ekranı izi {shown} ≠ panel izi {listed}"));
    }
    // The pending screen reads the public fingerprint from config.json (no key store access).
    let in_config = g.profile.load_config().map_err(|e| e.to_string())?.device_fingerprint;
    if in_config.as_deref() != Some(shown.as_str()) {
        return Err(format!("{name}: config.json izi {in_config:?} ≠ cihaz izi {shown}"));
    }
    admin.approve(&device).await?;
    steps.push(format!(
        "{name}: config.json izi = cihaz izi = panel izi; yönetici karşılaştırdı ({}) ve onayladı",
        guide_client::group_fingerprint(&shown)
    ));
    let state = g
        .wait_enrollment(std::time::Duration::from_secs(2), std::time::Duration::from_secs(60))
        .await
        .ctx("yoklama")?;
    if state != guide_contracts::EnrollmentState::Approved {
        return Err(format!("{name}: onay sonrası yoklama {state:?}"));
    }
    let chain = std::fs::read_to_string(g.profile.cert_path()).ctx("sertifika")?;
    steps.push(format!(
        "{name}: APPROVED, sertifika kuruldu (zincirde {} sertifika: yaprak + ara CA)",
        chain.matches("BEGIN CERTIFICATE").count()
    ));
    let me = g.login(name, &password).await.ctx("login")?;
    if me.device_id.map(|d| d.to_string()) != Some(device.clone()) {
        return Err(format!("{name}: /me cihaz kimliği uyuşmuyor"));
    }
    steps.push(format!("{name}: giriş yaptı, /me cihaz={device}"));
    Ok(Member {
        name: name.into(),
        user_id,
        device_id: device.parse().ctx("uuid")?,
        password,
    })
}
