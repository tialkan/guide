//! ADR 0005: the edge's constrained issuing CA. Signs approved device CSRs (90 days), keeps the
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

/// Sign `csr_pem` for `device_id` and record the certificate (call inside the transaction that
/// binds it to the device).
pub async fn issue(ca: &IssuingCa, device_id: &str, csr_pem: &str) -> laravel::Result<IssuedCert> {
    let issued = ca
        .sign_device_csr(csr_pem, device_id)
        .map_err(|_| laravel::Error::from(ApiErr::bad_request("invalid_csr")))?;
    let now = now_ms();
    db::query!(
        "INSERT INTO device_certificates (fingerprint, device_id, serial_hex, not_after, issued_at)
         VALUES ({issued.fingerprint}, {device_id}, {issued.serial_hex}, {issued.not_after}, {now})"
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

async fn build_crl(ca: &IssuingCa) -> ApiResult<String> {
    let rows = db::query!(
        "SELECT serial_hex, revoked_at FROM device_certificates WHERE revoked_at IS NOT NULL ORDER BY revoked_at"
    )
    .select_as::<RevokedRow>()
    .await?;
    let revoked: Vec<(String, i64)> = rows.into_iter().map(|r| (r.serial_hex, r.revoked_at / 1000)).collect();
    // Revocations only accumulate, so the count is a monotonic CRL number.
    let number = revoked.len() as u64 + 1;
    ca.crl(&revoked, number).map_err(|_| ApiErr::internal())
}

/// The current CRL (PEM), signed by the issuing CA. `GET /pki/crl`.
pub async fn crl_pem<A: ?Sized>(_app: &A) -> ApiResult<String> {
    current_crl().await
}

pub async fn current_crl() -> ApiResult<String> {
    build_crl(&require()?).await
}

/// Panel and API summary. Never exposes key material.
pub async fn issuing_status<A: ?Sized>(_app: &A) -> IssuingCaStatus {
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
