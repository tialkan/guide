use laravel::db::{self, Transaction};

/// ADR 0008: issued renewals, so a lost renewal response can be fetched again (same CSR → same
/// certificate, 5 minute window) instead of locking the device out.
pub async fn migrate(_tx: &mut Transaction<'_>) -> laravel::Result<()> {
    db::query!(
        "CREATE TABLE certificate_renewals (
            device_id TEXT NOT NULL REFERENCES devices(id),
            csr_fingerprint TEXT NOT NULL,
            cert_fingerprint TEXT NOT NULL,
            certificate_pem TEXT NOT NULL,
            issued_at INTEGER NOT NULL,
            PRIMARY KEY (device_id, csr_fingerprint)
        );"
    )
    .unprepared()
    .await?;
    Ok(())
}
