//! ADR 0005: the edge's constrained issuing CA. Signs approved device CSRs (90 days, never past its
//! own end), keeps the
//! issued serials for the CRL, publishes the CRL and pushes it into the TLS client verifier.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, Weak};

pub use guide_contracts::IssuingCaStatus;
use guide_pki::{IssuedCert, IssuingCa, RevocableVerifier};
use laravel::db;

use super::support::{ApiErr, ApiResult, data_dir, iso, now_ms};
use crate::config::guide::Guide;

/// Load the issuing CA. `Ok(None)`: not configured (no env, and no development default file).
/// A configured but unreadable or invalid CA is an error; it is never regenerated.
pub fn load() -> Result<Option<IssuingCa>, &'static str> {
    let guide = Guide::current();
    let set = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.is_empty());
    if set(&guide.issuing_ca_cert) != set(&guide.issuing_ca_key) {
        return Err("issuing_ca_incomplete");
    }
    let Some((cert, key)) = guide.issuing_ca_paths() else {
        return Ok(None);
    };
    let explicit = set(&guide.issuing_ca_key);
    if !explicit && !cert.exists() && !key.exists() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::metadata(&key) {
            Ok(meta) if meta.permissions().mode() & 0o077 != 0 => return Err("issuing_ca_key_permissions"),
            Ok(_) => {}
            Err(_) => return Err("issuing_ca_unreadable"),
        }
    }
    IssuingCa::load(&cert, &key).map(Some).map_err(|error| {
        tracing::error!(error = %error, "issuing CA could not be loaded");
        "issuing_ca_unreadable"
    })
}

/// The issuing CA, or 503 when the edge cannot sign (CSR enrollment unavailable).
pub fn require() -> ApiResult<IssuingCa> {
    match load() {
        Ok(Some(ca)) => Ok(ca),
        Ok(None) => Err(ApiErr::unavailable("issuing_ca_unavailable")),
        Err(code) => Err(ApiErr::unavailable(code)),
    }
}

/// As [`require`], for signing: a certificate from an expired CA could never be used.
pub fn require_signing() -> ApiResult<IssuingCa> {
    let ca = require()?;
    match ca.not_after() {
        Ok(end) if end * 1000 > now_ms() => Ok(ca),
        Ok(_) => Err(ApiErr::unavailable("issuing_ca_expired")),
        Err(_) => Err(ApiErr::unavailable("issuing_ca_unreadable")),
    }
}

/// What a renewal has to add when the issuing CA ends before a full device certificate would.
const MIN_GAIN_SECS: i64 = 86_400;

/// Refuse to replace a certificate by one that ends no later: near the end of the issuing CA every
/// renewal gets the same end, and clients that renew by remaining time would do so without end.
/// A certificate without a recorded issuer comes from a version that let it outlive its CA: the end
/// it names may be later than the one it really has, so it is always replaced (once).
pub async fn worth_renewing(ca: &IssuingCa, current: &str) -> ApiResult<()> {
    let ca_end = ca.not_after().map_err(|_| ApiErr::internal())?;
    if ca_end >= now_ms() / 1000 + guide_pki::ISSUED_DEVICE_DAYS * 86_400 {
        return Ok(());
    }
    let current_end = db::query!(
        "SELECT not_after FROM device_certificates WHERE fingerprint = {current} AND issuer_fingerprint IS NOT NULL"
    )
    .scalar::<i64>()
    .await?;
    if current_end.is_some_and(|end| ca_end - end < MIN_GAIN_SECS) {
        tracing::warn!("Cihaz sertifikası yenilenmedi: ara CA'nın süresi doluyor. Yeni ara CA kurun.");
        return Err(ApiErr::conflict("renewal_not_longer"));
    }
    Ok(())
}

/// Sign `csr_pem` for `device_id` and record the certificate (call inside the transaction that
/// binds it to the device).
pub async fn issue(ca: &IssuingCa, device_id: &str, csr_pem: &str) -> laravel::Result<IssuedCert> {
    let issued = ca
        .sign_device_csr(csr_pem, device_id)
        .map_err(|_| laravel::Error::from(ApiErr::bad_request("invalid_csr")))?;
    let issuer = ca.fingerprint().map_err(|_| laravel::Error::from(ApiErr::internal()))?;
    let now = now_ms();
    db::query!(
        "INSERT INTO device_certificates (fingerprint, device_id, serial_hex, not_after, issued_at, issuer_fingerprint)
         VALUES ({issued.fingerprint}, {device_id}, {issued.serial_hex}, {issued.not_after}, {now}, {issuer})"
    )
    .insert()
    .await?;
    Ok(issued)
}

/// Mark the certificates of `device_id` (or one fingerprint) revoked. Inside a transaction.
pub async fn revoke_device(device_id: &str) -> laravel::Result<()> {
    let now = now_ms();
    db::query!(
        "UPDATE device_certificates SET revoked_at = {now} WHERE device_id = {device_id} AND revoked_at IS NULL"
    )
    .update()
    .await?;
    Ok(())
}

pub async fn revoke_fingerprint(fingerprint: &str) -> laravel::Result<()> {
    let now = now_ms();
    db::query!(
        "UPDATE device_certificates SET revoked_at = {now} WHERE fingerprint = {fingerprint} AND revoked_at IS NULL"
    )
    .update()
    .await?;
    Ok(())
}

/// Application-layer revocation check for a presented certificate.
pub async fn is_revoked(fingerprint: &str) -> laravel::Result<bool> {
    Ok(db::query!(
        "SELECT COUNT(*) FROM device_certificates WHERE fingerprint = {fingerprint} AND revoked_at IS NOT NULL"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0)
        > 0)
}

#[derive(db::FromRow)]
struct RevokedRow {
    serial_hex: String,
    revoked_at: i64,
}

/// Only this CA's certificates: a CRL speaks for its issuer. Devices of an earlier CA are refused by
/// the application-layer check. Certificates without a recorded issuer predate the record and stay.
async fn build_crl(ca: &IssuingCa) -> ApiResult<String> {
    let issuer = ca.fingerprint().map_err(|_| ApiErr::internal())?;
    let rows = db::query!(
        "SELECT serial_hex, revoked_at FROM device_certificates
         WHERE revoked_at IS NOT NULL AND (issuer_fingerprint IS NULL OR issuer_fingerprint = {issuer}) ORDER BY revoked_at"
    )
    .select_as::<RevokedRow>()
    .await?;
    let revoked: Vec<(String, i64)> = rows.into_iter().map(|r| (r.serial_hex, r.revoked_at / 1000)).collect();
    // Revocations only accumulate, so the count is a monotonic CRL number.
    let number = revoked.len() as u64 + 1;
    ca.crl(&revoked, number).map_err(|_| ApiErr::internal())
}

/// The current CRL (PEM), signed by the issuing CA. `GET /pki/crl`.
pub async fn current_crl() -> ApiResult<String> {
    build_crl(&require()?).await
}

/// Panel and API summary. Never exposes key material.
pub async fn issuing_status() -> IssuingCaStatus {
    let issued = db::query!("SELECT COUNT(*) FROM device_certificates")
        .scalar::<i64>()
        .await
        .ok()
        .flatten()
        .unwrap_or(0);
    let revoked = db::query!("SELECT COUNT(*) FROM device_certificates WHERE revoked_at IS NOT NULL")
        .scalar::<i64>()
        .await
        .ok()
        .flatten()
        .unwrap_or(0);
    let mut status = IssuingCaStatus {
        configured: false,
        fingerprint: None,
        not_after: None,
        error_code: None,
        issued_certificates: issued,
        revoked_certificates: revoked,
    };
    match load() {
        Ok(Some(ca)) => {
            status.configured = true;
            status.fingerprint = ca.fingerprint().ok();
            status.not_after = ca.not_after().ok().map(|s| iso(s * 1000));
        }
        Ok(None) => {}
        Err(code) => status.error_code = Some(code.into()),
    }
    status
}

// ---------------------------------------------------------------- TLS verifier registry

static VERIFIERS: LazyLock<Mutex<HashMap<PathBuf, Weak<RevocableVerifier>>>> = LazyLock::new(Default::default);

/// Attach the listener's verifier to this node (keyed by data directory) so revocations reach
/// new handshakes immediately.
pub fn register_verifier(verifier: &Arc<RevocableVerifier>) {
    VERIFIERS.lock().unwrap().insert(data_dir(), Arc::downgrade(verifier));
}

/// Rebuild the CRL and apply it to this node's TLS verifier. Failures are logged; the
/// application-layer check (`is_revoked` and device status) still refuses revoked certificates.
pub async fn publish_crl() {
    let verifier = VERIFIERS.lock().unwrap().get(&data_dir()).and_then(Weak::upgrade);
    let Some(verifier) = verifier else { return };
    match current_crl().await {
        Ok(crl) => {
            if let Err(error) = verifier.set_crls(&[crl]) {
                tracing::error!(error = %error, "CRL could not be applied");
            }
        }
        Err(error) if error.code == "issuing_ca_unavailable" => {}
        Err(error) => tracing::error!(error = %error, "CRL could not be built"),
    }
}

/// Trust bundle for client certificates: the configured CA file plus the issuing CA's root.
pub fn client_roots(ca_pem: &str) -> String {
    let mut roots = ca_pem.to_string();
    if let Ok(Some(ca)) = load()
        && let Ok(root) = ca.root_pem()
    {
        roots.push_str(&root);
    }
    roots
}
